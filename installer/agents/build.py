"""Собирает автономные установщики агентов без профилей регистрации."""

import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

NOTICE = (
    "Агент AuditLedger собирает инвентаризацию на компьютере, где он установлен.\n"
    "Устанавливайте его на своих устройствах или с разрешения их владельца.\n\n"
)


def stage_agent(directory, platform, encoding, server):
    subprocess.run([server, "agent-payload", directory, platform], check=True)
    (directory / "terms.txt").write_text(NOTICE + (ROOT / "LICENSE").read_text(encoding="utf-8"),
                                         encoding=encoding)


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
    with tarfile.open(fileobj=payload, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for source in sorted(staging.iterdir()):
            archive.add(source, arcname=source.name)
    header = (HERE / "linux.sh").read_bytes().replace(b"\r\n", b"\n")
    with output.open("xb") as script:
        script.write(header.rstrip(b"\n") + b"\n")
        script.write(payload.getbuffer())
    output.chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=lambda value: Path(value).resolve())
    parser.add_argument("--nsis", required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--server", required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--platform", choices=("all", "windows", "linux"), default="all")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    version = tomllib.loads((ROOT / "server" / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    windows = f"AuditLedger-Agent-{version}-Windows-Setup.exe"
    linux = f"AuditLedger-Agent-{version}-Linux-Setup.run"
    guide = "AuditLedger-Agent-Guide.md"
    platforms = ("windows", "linux") if args.platform == "all" else (args.platform,)
    names = tuple({"windows": windows, "linux": linux}[platform] for platform in platforms) + (guide,)
    if any((args.output / name).exists() for name in (*names, "SHA256SUMS.txt")):
        parser.error("Choose an output directory without previously built agent installers.")

    with TemporaryDirectory(prefix="auditledger-agents-") as temp:
        root = Path(temp)
        for platform in platforms:
            if platform == "windows":
                build_windows(root / "windows", root / windows, version, args.nsis, args.server)
            else:
                build_linux(root / "linux", root / linux, args.server)
        (root / guide).write_bytes((HERE / "README.md").read_bytes())
        checksums = []
        for name in names:
            contents = (root / name).read_bytes()
            checksums.append(f"{sha256(contents).hexdigest()}  {name}\n")
            with (args.output / name).open("xb") as artifact:
                artifact.write(contents)
        if "linux" in platforms:
            (args.output / linux).chmod(0o755)
        with (args.output / "SHA256SUMS.txt").open("x", encoding="ascii", newline="\n") as hashes:
            hashes.writelines(checksums)
    for name in names:
        print(args.output / name)


if __name__ == "__main__":
    main()
