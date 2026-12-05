"""Stage a locked AuditLedger Windows payload and compile the interactive EXE."""

import argparse
import hashlib
import importlib.metadata as metadata
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from PIL import Image


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PYTHON_SHA256 = "b553e7dac884469b40e0740bb527271c3378f700b427e0485835f1bb6424361c"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def copy_npcap(args, payload):
    if args.npcap_oem is None:
        return
    if digest(args.npcap_oem) != args.npcap_sha256:
        raise ValueError("The Npcap OEM binary does not match the supplied SHA-256.")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = r"""
        $item = Get-Item -LiteralPath $env:AUDITLEDGER_NPCAP_BINARY -ErrorAction Stop
        $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName
        if ($signature.Status -ne 'Valid' -or $item.VersionInfo.ProductName -notmatch '^Npcap( OEM)?$') { exit 1 }
        if ($signature.SignerCertificate.Subject -notmatch '(?i)\b(?:Nmap Software LLC|Insecure\.Com LLC)\b') { exit 1 }
    """
    subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", command],
                   env={**os.environ, "AUDITLEDGER_NPCAP_BINARY": str(args.npcap_oem)}, check=True, timeout=30)
    destination = payload / "npcap"
    destination.mkdir()
    shutil.copy2(args.npcap_oem, destination / "npcap-oem.exe")
    shutil.copy2(HERE / "npcap.ps1", destination / "install.ps1")
    (destination / "license.txt").write_text(args.npcap_license.read_text(encoding="utf-8-sig"), encoding="utf-8")
    (destination / "sha256.txt").write_text(args.npcap_sha256, encoding="ascii")


def copy_packages(destination):
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {(row["name"], row["version"]) for row in lock["package"]}
    source = Path(sysconfig.get_path("purelib")).resolve()
    copied = set()
    for package in metadata.distributions(path=[str(source)]):
        name = re.sub(r"[-_.]+", "-", package.metadata["Name"]).lower()
        if (name, package.version) not in locked:
            continue
        for entry in package.files or ():
            path = package.locate_file(entry).resolve()
            if path.is_relative_to(source) and path.is_file() and path.suffix != ".pyc":
                target = destination / path.relative_to(source)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
        copied.add(name)
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    required = {re.match(r"[a-z0-9-]+", requirement)[0] for requirement in project["dependencies"]}
    if missing := required - copied:
        raise ValueError(f"Run from the uv-locked Windows virtual environment. Missing: {sorted(missing)}")


def copy_catalogs(args, destination):
    import auditledger.catalog as catalog
    from auditledger import oval_fstec, oval_profiles
    from auditledger.sources import bdu, cve

    destination.mkdir()
    if args.bdu_raw:
        with ZipFile(args.bdu) as source:
            bdu.xml_member(source)
        catalog.write_package(destination / "bdu.zip", "bdu", "complete",
                              [("vulxml.zip", bdu.URL, args.bdu.read_bytes())])
    else:
        shutil.copy2(args.bdu, destination / "bdu.zip")
    shutil.copy2(args.bda, destination / "bda.zip")
    for source in ("bdu", "bda"):
        with ZipFile(destination / f"{source}.zip") as archive:
            manifest = json.loads(archive.read("manifest.json"))
        if manifest["source"] != source or source == "bdu" and manifest["coverage"] != "complete":
            raise ValueError(f"Invalid installer seed for {source}")

    zip_file = args.cve / "cve-baseline.zip"
    meta_file = args.cve / "cve-baseline.json"
    asset = cve.verified_metadata(json.loads(meta_file.read_bytes()))
    if zip_file.stat().st_size != asset["size"] or digest(zip_file) != asset["sha256"]:
        raise ValueError("Bundled CVE baseline is incomplete or has the wrong hash.")
    for file in (zip_file, meta_file):
        shutil.copy2(file, destination / file.name)

    definitions = {"windows-smb-signing": ("windows", ROOT / "checks/windows-smb-signing.oval.xml", "AuditLedger")}
    for profile in args.oval:
        definitions[profile] = ("linux", args.assets / f"{profile}.xml.bz2", oval_profiles.PRESETS[profile])
    profiles = {}
    for profile, (platform, file, origin) in definitions.items():
        counts, stamp = oval_profiles.definitions(oval_profiles.unpack(file.read_bytes()))
        shutil.copy2(file, destination / file.name)
        profiles[profile] = {"platform": platform, "file": file.name, "origin": origin,
                             "timestamp": stamp, "rules": sum(counts.values())}
    manifest = {"cve": asset, "oval": profiles, "files": {}}
    if args.fstec_oval:
        with TemporaryDirectory(prefix="audit-oval-build-") as directory:
            edition = oval_fstec.import_archive(args.fstec_oval, Path(directory), expected_sha256=args.fstec_oval_sha256)
        name = "fstec-scanoval.zip"
        shutil.copy2(args.fstec_oval, destination / name)
        if digest(destination / name) != edition["sha256"]:
            raise ValueError("The bundled FSTEC archive changed while staging.")
        manifest["fstec_oval"] = {"file": name, "sha256": edition["sha256"], "origin": edition["origin"],
                                 "published_date": edition["published_date"], "records": edition["records"]}
    for path in destination.iterdir():
        manifest["files"][path.name] = {"sha256": digest(path), "bytes": path.stat().st_size}
    (destination / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def stage(args):
    payload = args.staging / "payload"
    payload.mkdir(parents=True)
    bundle = args.assets / "python.zip"
    if digest(bundle) != PYTHON_SHA256:
        raise ValueError("Bundled CPython archive differs from the official SHA-256.")
    with ZipFile(bundle) as archive:
        archive.extractall(payload / "python")
    (payload / "python" / "python314._pth").write_text(
        "python314.zip\n.\nLib/site-packages\n../app\n", encoding="ascii")
    copy_packages(payload / "python" / "Lib" / "site-packages")

    app = payload / "app"
    for name in ("auditledger", "checks", "contracts", "migrations"):
        shutil.copytree(ROOT / name, app / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for name in ("pyproject.toml", "uv.lock", "LICENSE"):
        shutil.copy2(ROOT / name, app / name)
    for name in ("runtime.py", "bootstrap.ps1", "service.ps1", "rollback.ps1"):
        shutil.copy2(HERE / name, payload / name)
    shutil.copy2(args.worker, payload / "audit-worker.exe")
    shutil.copy2(args.worker.with_name("audit_worker.dll"), payload / "audit_worker.dll")
    for name in ("bin", "lib", "share"):
        shutil.copytree(args.postgres / name, payload / "postgres" / name)
    for name in ("pg_dump.exe", "pg_restore.exe"):
        shutil.copy2(args.pg_tools / name, payload / "postgres" / "bin" / name)
    shutil.copy2(args.assets / "postgres.COPYRIGHT", payload / "postgres" / "COPYRIGHT")
    (payload / "age").mkdir()
    for file in ("age.exe", "age-keygen.exe", "LICENSE"):
        shutil.copy2(args.age / file, payload / "age" / file)
    for name in ("legal-use.md", "operations.md", "third-party.md"):
        destination = payload / "docs" / name
        destination.parent.mkdir(exist_ok=True)
        shutil.copy2(ROOT / "docs" / name, destination)
    shutil.copy2(ROOT / "LICENSE", payload / "LICENSE")
    shutil.copy2(args.guide, payload / "AuditLedger-Guide.html")
    with Image.open(ROOT / "auditledger" / "static" / "supernova.png") as art:
        art.save(payload / "AuditLedger.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                                                     (64, 64), (128, 128), (256, 256)])
    copy_npcap(args, payload)
    manifest = copy_catalogs(args, payload / "catalogs")
    print(json.dumps(manifest, ensure_ascii=False, indent=2), flush=True)
    check_payload_runtime(payload)


def check_payload_runtime(payload):
    """Check the bundled runtime even when compiling a previously staged payload."""
    executable = payload / "python" / "python.exe"
    smoke = """
import sys
import auditledger.app, psycopg, pyodbc, cryptography, reportlab
from pysnmp.hlapi.v3arch.asyncio import get_cmd
from auditledger.windows_audit import windows_range_library
windows_range_library(sys.argv[1])
"""
    subprocess.run([executable, "-c", smoke, payload / "audit_worker.dll"], check=True)


def check_staged_catalogs(directory):
    """Reject files left by a concurrent catalog import or a partial staging run."""
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    expected = set(manifest["files"]) | {"manifest.json"}
    actual = {entry.name: entry.is_file() for entry in directory.iterdir()}
    extras = actual.keys() - expected
    missing = {name for name in expected if not actual.get(name)}
    if extras or missing:
        raise ValueError(f"Staged catalog contents differ from the manifest. "
                         f"Extra: {sorted(extras)}. Missing: {sorted(missing)}.")
    for name, metadata in manifest["files"].items():
        if digest(directory / name) != metadata["sha256"]:
            raise ValueError(f"Staged catalog checksum differs from the manifest: {name}")


def compile_setup(args):
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    args.output.mkdir(parents=True, exist_ok=True)
    filename = f"AuditLedger-{version}-Windows-x64-Setup.exe"
    destination = args.output / filename
    terms = args.staging / "terms.txt"
    notice = (HERE / "notice.txt").read_text(encoding="utf-8")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    payload = args.staging / "payload"
    check_staged_catalogs(payload / "catalogs")
    check_payload_runtime(payload)
    npcap = payload / "npcap"
    definitions = []
    if npcap.exists():
        if digest(npcap / "npcap-oem.exe") != (npcap / "sha256.txt").read_text(encoding="ascii"):
            raise ValueError("Staged Npcap OEM binary does not match the staged SHA-256.")
        notice = notice.rstrip() + "\n\nNpcap OEM\n\n" + (npcap / "license.txt").read_text(encoding="utf-8")
        definitions.append("/DNPCAP_OEM")
    terms.write_text(notice.rstrip() + "\n\n" + license_text, encoding="utf-8-sig")
    subprocess.run([args.nsis, "/V2", "/INPUTCHARSET", "UTF8", f"/DVERSION={version}",
                    f"/DPAYLOAD={payload}", f"/DOUTPUT={destination}", f"/DTERMS={terms}", *definitions,
                    HERE / "setup.nsi"], check=True)
    checksum = digest(destination)
    (args.output / f"{filename}.sha256").write_text(f"{checksum}  {filename}\n", encoding="ascii")
    print(f"{destination} · SHA-256 {checksum}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("staging", "assets", "postgres", "pg-tools", "age", "worker", "bdu", "bda", "cve", "nsis", "output"):
        parser.add_argument(f"--{name}", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--bdu-raw", action="store_true")
    parser.add_argument("--oval", action="append", default=[])
    parser.add_argument("--fstec-oval", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--fstec-oval-sha256")
    parser.add_argument("--stage-only", action="store_true")
    parser.add_argument("--compile-only", action="store_true")
    parser.add_argument("--guide", type=Path, default=ROOT / "docs" / "manual" / "manual.html",
                        help="Standalone HTML guide embedded in the Windows setup")
    parser.add_argument("--npcap-oem", type=Path, help="Licensed, redistributable Npcap OEM installer")
    parser.add_argument("--npcap-sha256", help="Approved SHA-256 for the supplied OEM installer")
    parser.add_argument("--npcap-license", type=Path, help="UTF-8 acknowledgement or license supplied for redistribution")
    args = parser.parse_args()
    if args.fstec_oval or args.fstec_oval_sha256:
        if args.compile_only or not (args.fstec_oval and re.fullmatch(r"[0-9a-fA-F]{64}", args.fstec_oval_sha256 or "")):
            parser.error("Staging Windows OVAL requires --fstec-oval and --fstec-oval-sha256 together.")
        args.fstec_oval_sha256 = args.fstec_oval_sha256.lower()
    if args.npcap_oem or args.npcap_sha256 or args.npcap_license:
        if args.compile_only or not (args.npcap_oem and args.npcap_license and
                                     re.fullmatch(r"[0-9a-fA-F]{64}", args.npcap_sha256 or "")):
            parser.error("Staging Npcap requires --npcap-oem, --npcap-sha256 and --npcap-license together.")
        args.npcap_oem = args.npcap_oem.resolve(strict=True)
        args.npcap_license = args.npcap_license.resolve(strict=True)
        args.npcap_sha256 = args.npcap_sha256.lower()
    sys.path.insert(0, str(ROOT))
    if not args.compile_only:
        stage(args)
    if not args.stage_only:
        compile_setup(args)


if __name__ == "__main__":
    main()
