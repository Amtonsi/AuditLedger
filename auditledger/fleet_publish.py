"""Публикует подготовленный экспорт под постоянным именем для обнаружения в каталоге."""

import gzip
import ipaddress
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import applicability, export_signature, folder_snapshots, node_sources, oval, oval_evaluator
from .snapshot_time import in_window, instant_key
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


def publish(file, directory, platform, kind, scope=None, address=None, *, signing_key=None, project=None, source_id=None,
            expected_hostname=None, gzip_output=False):
    if (signing_key is not None and (project is None or source_id is None)
            or signing_key is None and (project is not None or source_id is not None)):
        raise CatalogError("Для подписи укажите вместе --signing-key, --project и --source-id.")
    limit = {folder_snapshots.FORMAT: folder_snapshots.MAX_BYTES,
             "inventory": applicability.MAX_REPORT}.get(kind, oval.MAX_RESULTS_FILE)
    with file.open("rb") as handle:
        data = handle.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise CatalogError("Выгрузка пуста или превышает допустимый размер.")
    compressed_input = file.suffix.lower() == ".gz"
    if (compressed_input or gzip_output) and kind != folder_snapshots.FORMAT:
        raise CatalogError("Сжатие gzip поддерживается для формата windows-snapshot.")
    encoded = data if compressed_input else None
    if compressed_input:
        data = node_sources.unpack_snapshot(data, limit)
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
    if expected_hostname is not None and kind != folder_snapshots.FORMAT:
        raise CatalogError("Проверка имени источника поддерживается для формата windows-snapshot.")
    if kind == folder_snapshots.FORMAT:
        if signing_key is None or platform != "windows":
            raise CatalogError("Для снимков сборщика Windows нужны платформа windows и подпись.")
        target = next(iter(targets))
        report = folder_snapshots.parse(data, str(target), expected_hostname)
        if expected_hostname is not None:
            from .snapshot_supplement import MAX_AGE

            captured = instant_key(report.get("facts_captured_at"))
            now = datetime.now(timezone.utc)
            if not in_window(captured, instant_key((now - MAX_AGE).isoformat()), instant_key(now.isoformat())):
                raise CatalogError("Публикация по расписанию требует свежей даты сбора с часовым поясом.")
            hardware = report["audit"]["sections"]["hardware"].get("value", {})
            addresses = set()
            for interface in hardware.get("interfaces", []):
                for value in interface.get("addresses", []):
                    if isinstance(value, str):
                        try:
                            addresses.add(ipaddress.ip_address(value.split("%", 1)[0]))
                        except ValueError:
                            continue
            if target not in addresses:
                raise CatalogError("Закреплённый IP не найден среди сетевых интерфейсов в снимке.")
    suffix = f"{kind}.{'json' if kind in ('inventory', folder_snapshots.FORMAT) else 'xml'}"
    if gzip_output and encoded is None:
        encoded = gzip.compress(data, compresslevel=6, mtime=0)
    if encoded is not None:
        if len(encoded) > limit:
            raise CatalogError("Сжатый снимок превышает допустимый размер.")
        data = encoded
        suffix += ".gz"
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
