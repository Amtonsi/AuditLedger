"""Подготавливает зафиксированный пакет AuditLedger для Windows и компилирует интерактивный EXE."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from PIL import Image


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PRODUCTION_CATALOG_MINIMUMS = {
    "bdu": {"records": 100_000, "bytes": 16 * 1024**2},
    "bda": {"records": 2_500, "bytes": 1024**2},
    "cve": {"records": 400_000, "bytes": 512 * 1024**2},
}
CVE_RECORD_NAME = re.compile(r"(?:^|/)CVE-[0-9]{4}-[0-9]{4,19}\.json$")


def production_catalog_metadata(source, path, records):
    size = path.stat().st_size
    minimum = PRODUCTION_CATALOG_MINIMUMS[source]
    if records < minimum["records"]:
        raise ValueError(f"{source.upper()} production record count is too small: "
                         f"{records} < {minimum['records']}.")
    if size < minimum["bytes"]:
        raise ValueError(f"{source.upper()} production size is too small: {size} < {minimum['bytes']} bytes.")
    return {"records": records, "bytes": size, "sha256": digest(path)}


def cve_record_count(path):
    with ZipFile(path) as outer:
        entries = outer.infolist()
        if len(entries) != 1 or not entries[0].filename.lower().endswith(".zip"):
            raise ValueError("CVE production payload must contain exactly one nested baseline ZIP.")
        with TemporaryDirectory(prefix="audit-cve-build-") as directory:
            nested = Path(directory) / "baseline.zip"
            with outer.open(entries[0]) as source, nested.open("wb") as destination:
                shutil.copyfileobj(source, destination)
            with ZipFile(nested) as baseline:
                names = [entry.filename for entry in baseline.infolist() if not entry.is_dir()]
                if len({name.casefold() for name in names}) != len(names):
                    raise ValueError("CVE production payload contains duplicate member names.")
                return sum(bool(CVE_RECORD_NAME.search(name)) for name in names)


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


def copy_catalogs(args, destination):
    import auditledger.catalog as catalog
    from auditledger import oval_fstec, oval_profiles
    from auditledger.sources import bdu, cve

    for source, path in (("bdu", args.bdu), ("bda", args.bda), ("cve", args.cve / "cve-baseline.zip")):
        expected = getattr(args, f"{source}_sha256", None)
        if expected is not None and digest(path) != expected.lower():
            raise ValueError(f"{source.upper()} input does not match the expected SHA-256.")

    destination.mkdir()
    if args.bdu_raw:
        with ZipFile(args.bdu) as source:
            bdu.xml_member(source)
        catalog.write_package(destination / "bdu.zip", "bdu", "complete",
                              [("vulxml.zip", bdu.URL, args.bdu.read_bytes())])
    else:
        shutil.copy2(args.bdu, destination / "bdu.zip")
    shutil.copy2(args.bda, destination / "bda.zip")
    measurements = {}
    for source in ("bdu", "bda"):
        path = destination / f"{source}.zip"
        with ZipFile(path) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            if manifest["source"] != source or source == "bdu" and manifest["coverage"] != "complete":
                raise ValueError(f"Invalid installer seed for {source}")
            records = 0
            for document in manifest["documents"]:
                data = archive.read(document["name"])
                if len(data) != document["size"] or hashlib.sha256(data).hexdigest() != document["sha256"]:
                    raise ValueError(f"Installer seed document size or checksum mismatch: {source}/{document['name']}")
                records += sum(1 for _ in catalog.import_records(source, data, document["url"]))
        measurements[source] = production_catalog_metadata(source, path, records)

    zip_file = args.cve / "cve-baseline.zip"
    meta_file = args.cve / "cve-baseline.json"
    asset = cve.verified_metadata(json.loads(meta_file.read_bytes()))
    if zip_file.stat().st_size != asset["size"] or digest(zip_file) != asset["sha256"]:
        raise ValueError("Bundled CVE baseline is incomplete or has the wrong hash.")
    measurements["cve"] = production_catalog_metadata("cve", zip_file, cve_record_count(zip_file))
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
    manifest = {"cve": asset, "oval": profiles, "catalogs": measurements, "files": {}}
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
    for name in ("bootstrap.ps1", "service.ps1", "rollback.ps1"):
        shutil.copy2(HERE / name, payload / name)
    stage_windows_script(payload)
    shutil.copy2(args.server, payload / "auditledger-server.exe")
    shutil.copy2(args.worker, payload / "audit-worker.exe")
    shutil.copy2(args.worker.with_name("audit_worker.dll"), payload / "audit_worker.dll")
    for name in ("bin", "lib", "share"):
        shutil.copytree(args.postgres / name, payload / "postgres" / name)
    for name in ("pg_dump.exe", "pg_restore.exe"):
        shutil.copy2(args.pg_tools / name, payload / "postgres" / "bin" / name)
    if args.postgres_runtime:
        copy_postgres_runtime(args.postgres_runtime, payload / "postgres" / "bin")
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


def copy_postgres_runtime(source, bindir):
    """Supplement a minimal MinGW build without replacing packaged libraries."""
    for name in ("libcrypto-3-x64.dll", "libssl-3-x64.dll", "libiconv-2.dll",
                 "libintl-8.dll", "libzstd.dll", "zlib1.dll"):
        if not (bindir / name).exists() and (source / name).is_file():
            shutil.copy2(source / name, bindir / name)


def check_postgres_runtime(payload):
    # The build shell may supply DLLs that Task Scheduler cannot find.
    bindir = (payload / "postgres" / "bin").resolve()
    env = dict(os.environ, PATH=str(bindir))
    for name in ("initdb", "postgres", "pg_ctl", "psql", "pg_dump", "pg_restore"):
        binary = bindir / f"{name}.exe"
        try:
            subprocess.run([binary, "--version"], check=True, env=env, cwd=bindir, timeout=30)
        except subprocess.CalledProcessError as error:
            code = error.returncode & 0xFFFFFFFF
            hint = " Check the bundled DLLs." if code == 0xC0000135 else ""
            raise ValueError(f"Bundled {binary.name} failed with 0x{code:08X}.{hint}") from error


def windows_script_bytes():
    # Windows PowerShell 5.1 treats files without a BOM as the active ANSI
    # code page. Use identical bytes regardless of the checkout line endings.
    source = ROOT / "auditledger" / "windows_rpc.ps1"
    return source.read_text(encoding="utf-8-sig").encode("utf-8-sig")


def stage_windows_script(payload):
    path = payload / "auditledger" / "windows_rpc.ps1"
    path.parent.mkdir(exist_ok=True)
    with path.open("xb") as target:
        target.write(windows_script_bytes())


def check_windows_script(payload):
    path = payload / "auditledger" / "windows_rpc.ps1"
    if path.is_symlink() or not path.is_file() or path.read_bytes() != windows_script_bytes():
        raise ValueError("Missing or inconsistent windows_rpc.ps1 in the staged payload.")


def check_payload_runtime(payload):
    """Проверяет нативный пакет даже при компиляции ранее подготовленного пакета."""
    from installer.build_paths import check_component_version, check_release_paths

    if (payload / "python").exists() or (payload / "runtime.py").exists() or (payload / "app").exists():
        raise ValueError("The production payload must not contain the legacy Python runtime or application.")
    for name in ("auditledger-server.exe", "audit-worker.exe", "audit_worker.dll"):
        path = payload / name
        with path.open("rb") as stream:
            if stream.read(2) != b"MZ":
                raise ValueError(f"Missing or invalid native payload component: {name}")
        check_release_paths(path)
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    for component in ("server", "windows-agent", "linux-agent"):
        with (ROOT / component / "Cargo.toml").open("rb") as manifest:
            package = tomllib.load(manifest)["package"]
        if component == "server" and package["version"] != version:
            raise ValueError("The server version does not match its installer.")
        check_component_version(payload / "auditledger-server.exe", package["name"], package["version"])
    check_windows_script(payload)
    check_postgres_runtime(payload)
    subprocess.run([payload / "auditledger-server.exe", "native-payload-smoke"], check=True)


def check_staged_catalogs(directory):
    """Отклоняет файлы, оставшиеся после параллельного импорта каталога или незавершённой подготовки пакета."""
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    measurements = manifest.get("catalogs")
    if not isinstance(measurements, dict) or set(measurements) != {"bdu", "bda", "cve"}:
        raise ValueError("Staged catalog manifest has no complete production measurements; stage it again.")
    for source in ("bdu", "bda", "cve"):
        recorded = measurements[source]
        name = f"{source}.zip" if source != "cve" else "cve-baseline.zip"
        measured = production_catalog_metadata(source, directory / name, recorded["records"])
        if measured != recorded:
            raise ValueError(f"Staged {source.upper()} production measurements differ from the manifest.")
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
    staging_inputs = ("assets", "postgres", "pg-tools", "age", "server", "worker", "bdu", "bda", "cve")
    compile_inputs = ("nsis", "output")
    for name in ("staging", *staging_inputs, *compile_inputs):
        parser.add_argument(f"--{name}", type=lambda value: Path(value).resolve(), required=name == "staging")
    parser.add_argument("--postgres-runtime", type=lambda value: Path(value).resolve(strict=True),
                        help="Trusted directory of redistributable MinGW DLLs for PostgreSQL staging")
    parser.add_argument("--bdu-raw", action="store_true")
    for source in ("bdu", "bda", "cve"):
        parser.add_argument(f"--{source}-sha256",
                            help=f"Expected SHA-256 of the supplied {source.upper()} production input")
    parser.add_argument("--oval", action="append", default=[])
    parser.add_argument("--fstec-oval", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--fstec-oval-sha256")
    parser.add_argument("--stage-only", action="store_true")
    parser.add_argument("--compile-only", action="store_true")
    parser.add_argument("--guide", type=Path,
                        help="Standalone HTML guide embedded in the Windows setup")
    parser.add_argument("--npcap-oem", type=Path, help="Licensed, redistributable Npcap OEM installer")
    parser.add_argument("--npcap-sha256", help="Approved SHA-256 for the supplied OEM installer")
    parser.add_argument("--npcap-license", type=Path, help="UTF-8 acknowledgement or license supplied for redistribution")
    args = parser.parse_args()
    for source in ("bdu", "bda", "cve"):
        option = f"{source}_sha256"
        value = getattr(args, option)
        if value is not None:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
                parser.error("Catalog SHA-256 options require 64 hexadecimal digits.")
            setattr(args, option, value.lower())
    if args.compile_only and args.stage_only:
        parser.error("--compile-only and --stage-only cannot be used together.")
    if args.compile_only and (args.oval or args.bdu_raw or args.bdu_sha256 or args.bda_sha256 or args.cve_sha256):
        parser.error("Catalog source options and SHA-256 pins require a fresh staging run.")
    if args.compile_only and args.guide is not None:
        parser.error("--guide requires a fresh staging run.")
    if args.guide is None:
        args.guide = ROOT / "docs" / "manual" / "manual.html"
    required = (() if args.compile_only else staging_inputs) + (() if args.stage_only else compile_inputs)
    missing = [f"--{name}" for name in required if getattr(args, name.replace("-", "_")) is None]
    if missing:
        parser.error("Required for this build: " + ", ".join(missing))
    if args.postgres_runtime and (args.compile_only or not args.postgres_runtime.is_dir()):
        parser.error("--postgres-runtime requires a directory and a fresh staging run.")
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
