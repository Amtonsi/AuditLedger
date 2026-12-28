"""Собирает автономные установщики агентов без профилей регистрации."""

import argparse
import gzip
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import stat
import subprocess
from runpy import run_path
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LINUX_FILES = ("auditledger-linux-agent", "install_endpoint_agent_linux.sh", "linux_inventory.sh")

NOTICE = (
    "Агент AuditLedger собирает инвентаризацию на компьютере, где он установлен.\n"
    "Устанавливайте его на своих устройствах или с разрешения их владельца.\n\n"
)


def linux_payload(directory, names):
    if (directory.is_symlink() or directory.is_junction() or not directory.is_dir()
            or {entry.name for entry in directory.iterdir()} != set(names)):
        raise ValueError("Incomplete or unexpected Linux agent payload.")
    paths = [directory / name for name in names]
    for path in paths:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (os.name == "nt" and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            raise ValueError("Linux agent payload must contain only ordinary, unlinked files.")
    return paths


def stage_agent(directory, platform, encoding, server):
    # Keep direct script invocation independent of the Python application.
    checks = run_path(str(HERE.parent / "build_paths.py"))

    subprocess.run([server, "agent-payload", directory, platform], check=True)
    if platform == "linux":
        # Reject links before opening the binary or writing the license.
        linux_payload(directory, LINUX_FILES)
    binary = "auditledger-agent.exe" if platform == "windows" else "auditledger-linux-agent"
    checks["check_release_paths"](directory / binary)
    with (ROOT / f"{platform}-agent" / "Cargo.toml").open("rb") as manifest:
        package = tomllib.load(manifest)["package"]
    version, _ = package_metadata(platform)
    if package["version"] != version:
        raise ValueError(f"The {platform} agent version does not match its installer.")
    checks["check_component_version"](directory / binary, package["name"], version)
    with (directory / "terms.txt").open("x", encoding=encoding, newline="\n" if platform == "linux" else None) as terms:
        terms.write(NOTICE + (ROOT / "LICENSE").read_text(encoding="utf-8"))


def build_windows(staging, output, version, nsis, server):
    stage_agent(staging, "windows", "utf-8-sig", server)
    with Image.open(ROOT / "auditledger" / "static" / "supernova.png") as art:
        art.save(staging / "AuditLedger.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                                                     (64, 64), (128, 128), (256, 256)])
    subprocess.run([nsis, "/V3", "/WX", "/INPUTCHARSET", "UTF8", f"/DVERSION={version}",
                    f"/DPAYLOAD={staging}", f"/DOUTPUT={output}", HERE / "windows.nsi"], check=True)


def build_linux(staging, output, server):
    stage_agent(staging, "linux", "utf-8", server)
    payload = BytesIO()
    with (
        gzip.GzipFile(filename="", fileobj=payload, mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive,
    ):
        for source in linux_payload(staging, (*LINUX_FILES, "terms.txt")):
            # A fresh header never looks up the builder's uid, gid or account names.
            member = tarfile.TarInfo(source.name)
            member.mode = 0o644 if source.name == "terms.txt" else 0o755
            with source.open("rb") as stream:
                member.size = os.fstat(stream.fileno()).st_size
                archive.addfile(member, stream)
    header = (HERE / "linux.sh").read_bytes().replace(b"\r\n", b"\n")
    with output.open("xb") as script:
        script.write(header.rstrip(b"\n") + b"\n")
        script.write(payload.getbuffer())
    output.chmod(0o755)


def package_metadata(platform):
    # Windows has its own crate and release cycle. Linux follows the server.
    component, suffix = {
        "windows": ("windows-agent", "Windows-Setup.exe"),
        "linux": ("server", "Linux-Setup.run"),
    }[platform]
    with (ROOT / component / "Cargo.toml").open("rb") as manifest:
        version = tomllib.load(manifest)["package"]["version"]
    return version, f"AuditLedger-Agent-{version}-{suffix}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=lambda value: Path(value).resolve())
    parser.add_argument("--nsis", required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--server", required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--platform", choices=("all", "windows", "linux"), default="all")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    guide = "AuditLedger-Agent-Guide.md"
    platforms = ("windows", "linux") if args.platform == "all" else (args.platform,)
    packages = {platform: package_metadata(platform) for platform in platforms}
    names = tuple(name for _, name in packages.values()) + (guide,)
    if any((args.output / name).exists() for name in (*names, "SHA256SUMS.txt")):
        parser.error("Choose an output directory without previously built agent installers.")

    with TemporaryDirectory(prefix="auditledger-agents-") as temp:
        root = Path(temp)
        for platform, (version, name) in packages.items():
            if platform == "windows":
                build_windows(root / "windows", root / name, version, args.nsis, args.server)
            else:
                build_linux(root / "linux", root / name, args.server)
        (root / guide).write_bytes((HERE / "README.md").read_bytes())
        checksums = []
        for name in names:
            contents = (root / name).read_bytes()
            checksums.append(f"{sha256(contents).hexdigest()}  {name}\n")
            with (args.output / name).open("xb") as artifact:
                artifact.write(contents)
        if "linux" in packages:
            (args.output / packages["linux"][1]).chmod(0o755)
        with (args.output / "SHA256SUMS.txt").open("x", encoding="ascii", newline="\n") as hashes:
            hashes.writelines(checksums)
    for name in names:
        print(args.output / name)


if __name__ == "__main__":
    main()
