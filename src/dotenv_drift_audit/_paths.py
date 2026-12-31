"""Network-safe, symlink/junction-aware path resolution and bounded file reads (Policy P1)."""

from __future__ import annotations

import contextlib
import ctypes
import os
import stat
import sys
from pathlib import Path

from dotenv_drift_audit.models import InputError
from dotenv_drift_audit.redactor import redact_path

DRIVE_REMOTE = 4
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
IO_REPARSE_TAG_SYMLINK = 0xA000000C
_LINK_REPARSE_TAGS = frozenset({IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK})
_MAX_SYMLINK_HOPS = 16
# `\\?\` device paths that stay on this machine. Every other device path is refused, because the
# NT namespace can spell a share without `UNC` (`\\?\GLOBALROOT\Device\Mup\host\share`).
_LOCAL_DEVICE_ROOTS = ("volume{", "containermappeddirectories\\", "vmsmb\\")


def _get_drive_type(root: str) -> int:
    """Return Win32 GetDriveTypeW code without touching network shares (0 on non-Windows)."""
    # One positive platform test and one exit: an early `return` for non-Windows makes the rest
    # of the body unreachable for `mypy --strict` (warn_unreachable) on the Linux CI runners.
    code = 0
    if sys.platform == "win32":
        windll = getattr(ctypes, "windll", None)
        if windll is not None:
            with contextlib.suppress(AttributeError, OSError):
                code = int(windll.kernel32.GetDriveTypeW(root))
    return code


def _strip_win_device_prefix(path_text: str) -> str:
    for prefix in ("\\\\?\\UNC\\", "\\??\\UNC\\", "//?/UNC/"):
        if path_text.upper().startswith(prefix.upper()):
            return "\\\\" + path_text[len(prefix) :]
    for prefix in ("\\\\?\\", "\\??\\", "//?/"):
        if path_text.startswith(prefix):
            rest = path_text[len(prefix) :]
            if len(rest) >= 2 and rest[0].isalpha() and rest[1] == ":":
                return rest
            # Volume mount points, container bind mounts and other NT namespace paths only
            # stay absolute (and recognisable) with their device prefix.
            return "\\\\?\\" + rest
    return path_text


def is_network_path(path_text: str) -> bool:
    """Return True if path_text targets UNC, WSL UNC, or a mapped Windows network drive."""
    if not path_text:
        return False
    norm = _strip_win_device_prefix(path_text.strip())
    if norm.startswith("\\\\?\\") and norm[4:].lower().startswith(_LOCAL_DEVICE_ROOTS):
        return False
    if norm.startswith(("\\\\", "//")):
        return True
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        drive_root = f"{norm[0].upper()}:\\"
        if _get_drive_type(drive_root) == DRIVE_REMOTE:
            return True
    return False


def is_link_stat(st: os.stat_result) -> bool:
    """Return True for POSIX symlinks and Windows symlinks/NTFS junctions (not OneDrive)."""
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return bool(reparse_tag in _LINK_REPARSE_TAGS)


def is_link_path(path: Path) -> bool:
    """Return True if path itself is a symlink or Windows NTFS junction."""
    if is_network_path(str(path)):
        return True
    try:
        return is_link_stat(os.lstat(path))
    except OSError:
        return False


def _reject_network(path_text: str, shown: str) -> None:
    if is_network_path(path_text):
        raise InputError(
            f"Refusing to access network or remote path (offline read-only policy): {shown}"
        )


def _access_error(shown: str, exc: Exception) -> InputError:
    reason = getattr(exc, "strerror", None) or type(exc).__name__
    return InputError(f"Unable to access {shown}: {reason}")


def path_kind(path: Path, shown: str) -> str:
    """Return "file", "dir", "other", or "" when missing.

    `Path.exists()` raises on unreadable parents and over-long names (Python 3.10-3.13), so an
    inaccessible path becomes an InputError here instead of a traceback with exit code 1.
    """
    try:
        if not path.exists():
            return ""
        if path.is_file():
            return "file"
        return "dir" if path.is_dir() else "other"
    except (OSError, ValueError) as exc:
        raise _access_error(shown, exc) from None


def list_directory(path: Path, shown: str) -> list[Path]:
    """Return the sorted entries of a directory, or raise InputError when it is unreadable."""
    try:
        return sorted(path.iterdir())
    except OSError as exc:
        raise _access_error(shown, exc) from None


def safe_resolve(path: Path) -> Path:
    """Resolve symlinks/junctions safely without ever probing network targets."""
    raw = str(path)
    shown = redact_path(raw)
    _reject_network(raw, shown)

    if path.is_absolute():
        current = path
    else:
        cwd_str = os.getcwd()
        _reject_network(cwd_str, shown)
        current = Path(cwd_str) / path

    for _ in range(_MAX_SYMLINK_HOPS):
        _reject_network(str(current), shown)
        parts = current.parts
        if not parts:
            return current
        built = Path(parts[0])
        restarted = False
        for idx, part in enumerate(parts[1:], start=1):
            built = built / part
            _reject_network(str(built), shown)
            try:
                st = os.lstat(built)
            except OSError:
                return current
            if is_link_stat(st):
                try:
                    raw_target = os.readlink(built)
                except OSError as exc:
                    reason = exc.strerror or type(exc).__name__
                    raise InputError(f"Unable to read link target for {shown}: {reason}") from None
                target_str = _strip_win_device_prefix(raw_target)
                _reject_network(target_str, shown)
                target_path = Path(target_str)
                if not target_path.is_absolute():
                    target_path = built.parent / target_path
                rest = parts[idx + 1 :]
                current = target_path.joinpath(*rest) if rest else target_path
                restarted = True
                break
        if not restarted:
            return built

    raise InputError(f"Path exceeds maximum symlink/junction depth ({_MAX_SYMLINK_HOPS}): {shown}")


def read_bounded_utf8(
    path: Path,
    *,
    max_bytes: int,
    shown: str,
    label: str = "file",
    not_found_label: str | None = None,
    utf8_label: str | None = None,
) -> tuple[str, bool]:
    """Read a bounded UTF-8 text file safely (Policy P1, UTF-16 BOM hint, 5 MiB cap)."""
    nf = not_found_label if not_found_label is not None else label.capitalize()
    u8 = utf8_label if utf8_label is not None else label.capitalize()
    resolved = safe_resolve(path)
    kind = path_kind(resolved, shown)
    if not kind:
        raise InputError(f"{nf} not found: {shown}")
    if kind != "file":
        expected = "file" if label == "env file" else label
        raise InputError(f"Expected a {expected}, got directory or special path: {shown}")

    try:
        with resolved.open("rb") as fh:
            if os.fstat(fh.fileno()).st_size > max_bytes:
                raise InputError(
                    f"{label.capitalize()} exceeds maximum supported size ({max_bytes} bytes): "
                    f"{shown}"
                )
            raw_bytes = fh.read(max_bytes + 1)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise InputError(f"Unable to read {label} {shown}: {reason}") from None

    if len(raw_bytes) > max_bytes:
        raise InputError(
            f"{label.capitalize()} exceeds maximum supported size ({max_bytes} bytes): {shown}"
        )

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise InputError(
            f"{u8} is not valid UTF-8 (it is UTF-16, typical of Windows "
            f"PowerShell 5.1 '>' or Out-File; re-save it as UTF-8): {shown}"
        )
    if b"\x00" in raw_bytes:
        raise InputError(f"Binary or null-byte content detected in {label}: {shown}")

    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    payload = raw_bytes[3:] if has_bom else raw_bytes
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{u8} is not valid UTF-8: {shown}") from exc

    return text, has_bom
