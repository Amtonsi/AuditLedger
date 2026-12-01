"""Publish a prepared export with a stable name for directory discovery."""

import ipaddress
import tempfile
from pathlib import Path

from . import applicability, export_signature, folder_snapshots, oval, oval_evaluator
from .sources.base import CatalogError


def published_addresses(data, platform, kind):
    if kind == folder_snapshots.FORMAT:
        return []
    if kind == "inventory":
        facts = applicability.parse(data)
        if facts.method == "synthetic":
            raise CatalogError("Учебная инвентаризация не публикуется как отчёт узла.")
        return [facts.asset]
    if kind == "oval-results":
        report = oval.parse(data)
        oval.validate_node(report, platform)
        return report["addresses"]
    root = oval_evaluator.require_document(data, f"{{{oval.NS['s']}}}oval_system_characteristics",
                                           "Ожидаются OVAL System Characteristics.")
    return oval.addresses(root.find("s:system_info", oval.NS))


def write_atomic(destination, data):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
        temporary.replace(destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def publish(file, directory, platform, kind, scope=None, address=None, *, signing_key=None, project=None, source_id=None):
    if (signing_key is not None and (project is None or source_id is None)
            or signing_key is None and (project is not None or source_id is not None)):
        raise CatalogError("Для подписи укажите вместе --signing-key, --project и --source-id.")
    limit = {folder_snapshots.FORMAT: folder_snapshots.MAX_BYTES,
             "inventory": applicability.MAX_REPORT}.get(kind, oval.MAX_RESULTS_FILE)
    with file.open("rb") as handle:
        data = handle.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise CatalogError("Выгрузка пуста или превышает допустимый размер.")
    reported = published_addresses(data, platform, kind)
    if address and reported and str(ipaddress.ip_address(address)) not in {
        str(ipaddress.ip_address(value.strip())) for value in reported
    }:
        raise CatalogError("Указанного адреса нет в отчёте.")
    subnet = ipaddress.ip_network(scope) if scope else None
    targets = set()
    for value in [address] if address else reported:
        ip = ipaddress.ip_address(value.strip())
        if subnet is not None and ip not in subnet:
            continue
        if "%" not in str(ip) and not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local):
            targets.add(ip)
    if not targets:
        raise CatalogError("В выгрузке нет подходящего IP. Уточните область или укажите адрес узла.")
    if kind == folder_snapshots.FORMAT:
        if signing_key is None or platform != "windows":
            raise CatalogError("Для снимков сборщика Windows нужны платформа windows и подпись.")
        folder_snapshots.parse(data, str(next(iter(targets))))
    suffix = f"{kind}.{'json' if kind in ('inventory', folder_snapshots.FORMAT) else 'xml'}"
    key = export_signature.load_private_key(signing_key) if signing_key is not None else None
    written = []
    for ip in sorted(targets, key=lambda value: (value.version, int(value))):
        token = str(ip) if ip.version == 4 else ip.packed.hex()
        destination = directory / f"v{ip.version}-{token}.{platform}.{suffix}"
        if key is not None:
            signature = export_signature.sign(data, key, project=project, source=source_id, asset=str(ip),
                                              platform=platform, kind=kind)
            write_atomic(export_signature.signature_path(destination), signature.model_dump_json().encode("utf-8"))
        write_atomic(destination, data)
        written.append(destination)
    return written
