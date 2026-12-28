"""Fail packaging if a native artifact still carries private build locations."""
import os
from pathlib import Path
import re


# Other machines can supply previously built agents. Look for toolchain
# directories within a home directory, without blocking example user paths.
_PROFILE = re.compile(rb"(?:[a-z]:[/\\]users[/\\]|/(?:home|users)/)"
                      rb"[^\x00\r\n]{1,768}?[/\\](?:\.cargo(?:-home)?|\.rustup|\.tooling)[/\\]")


def build_roots():
    keys = ("USERPROFILE", "CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR",
            "AUDITLEDGER_TOOLCHAIN_ROOT", "TEMP", "TMP", "TMPDIR")
    roots = (Path(__file__).resolve().parents[1], Path.home(), *(os.environ.get(k) for k in keys))
    return list(dict.fromkeys(str(p) for p in roots if p and Path(p).is_absolute() and Path(p).parent != Path(p)))


def check_component_version(binary, component, version):
    """Catch stale build inputs. This metadata check does not verify authenticity."""
    label = f"{component} [{version}]".encode("ascii")
    if label not in binary.read_bytes():
        raise ValueError(f"Missing or mismatched version for {component}. Expected {version}.")


def check_release_paths(binary, *, roots=None):
    """Read data only. Never copy a private path or binary context into a build error."""
    data = binary.read_bytes().lower()
    paths = build_roots() if roots is None else roots
    for root in paths:
        value = str(root).replace("\\", "/").rstrip("/")
        if not value:
            continue
        # Any one prefix can contain both separator styles.
        for spelling in {value, value.lower(), value.upper()}:
            for encoding in ("utf-8", "utf-16-le"):
                separator = rb"[/\\]" + (b"\x00" if encoding == "utf-16-le" else b"")
                parts = (re.escape(part.encode(encoding).lower()) for part in spelling.split("/"))
                if re.search(separator.join(parts) + separator, data):
                    raise ValueError(f"Private build path in {binary.name}. Rebuild with path remapping.")
    if _PROFILE.search(data) or _wide_toolchain_path(data):
        raise ValueError(f"Private toolchain path in {binary.name}. Rebuild with path remapping.")


def _wide_toolchain_path(data):
    # Decode from the actual byte offset, even for an unaligned UTF-16 string.
    # Do not join separate strings across NULs or discard non-ASCII usernames.
    for match in re.finditer(rb"(?:[a-z]\x00:\x00[/\\]\x00u\x00s\x00e\x00r\x00s\x00[/\\]\x00"
                             rb"|/\x00(?:h\x00o\x00m\x00e\x00|u\x00s\x00e\x00r\x00s\x00)/\x00)", data):
        chunk = data[match.start():match.end() + 1600]
        path = chunk.decode("utf-16-le", errors="replace").partition("\0")[0]
        if _PROFILE.search(path.encode("utf-8")):
            return True
    return False
