"""Нормализует внешние сетевые наблюдения, не выполняя содержащийся в них ввод."""

import csv
import io
import re
from ipaddress import ip_address
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from .device_roles import nmap_roles, osquery_roles
from .sources.base import json_document


MAX_REPORT = 240 * 1024
NMAP_DOCTYPE = re.compile(r"(?m)^<!DOCTYPE nmaprun>[ \t]*\r?$")
SERVICE_NAME = re.compile(r"[A-Za-z0-9_./+-]{1,80}")
MAC_ADDRESS = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
TCP_ESTABLISHED = ("SF", "S1", "S2", "S3", "RSTO")
TCP_HANDSHAKE = re.compile(r"S[a-zA-Z]*h[a-zA-Z]*A")


class ReportError(ValueError):
    """Не удалось импортировать сетевой отчёт."""


def parse_report(source, data):
    if not data or len(data) > MAX_REPORT:
        raise ReportError("Файл пуст или превышает 240 КиБ.")
    try:
        encoding = "utf-16" if source.startswith("wireshark") and data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        content = data.decode(encoding)
        if source == "nmap":
            return parse_nmap(content)
        if source == "wireshark":
            return parse_capinfos(content)
        if source in ("wireshark-ipv4", "wireshark-ipv6"):
            return parse_conversations(content, int(source[-1]))
        if source == "zeek-conn":
            return parse_zeek(content)
        if source == "osquery":
            return parse_osquery(content)
    except ReportError:
        raise
    except (ParseError, DefusedXmlException, csv.Error, LookupError, ValueError, RecursionError) as exc:
        raise ReportError("Не удалось прочитать отчёт. Проверьте формат файла.") from exc
    raise ReportError("Неизвестный формат отчёта.")


def unsigned(value, upper):
    if value is None or not re.fullmatch(r"[0-9]{1,15}", value) or int(value) > upper:
        raise ReportError("Некорректное числовое поле отчёта.")
    return int(value)


def network_identity(hostname=None, mac=None):
    values = {}
    if isinstance(hostname, str):
        name = hostname.strip().rstrip(".").casefold()
        if 0 < len(name) <= 160 and all(char.isalnum() or char in ".-_" for char in name):
            values["name"] = name
    if isinstance(mac, str):
        address = mac.strip().lower().replace("-", ":")
        if MAC_ADDRESS.fullmatch(address) and address not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            values["mac"] = address
    return values


def parse_nmap(content):
    # Nmap записывает инертный doctype. Отклонять любые оставшиеся объявления DTD и сущностей.
    root = fromstring(NMAP_DOCTYPE.sub("", content, count=1), forbid_dtd=True,
                      forbid_entities=True, forbid_external=True)
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise ReportError("Выберите XML-отчёт Nmap.")
    hosts = root.findall("host")
    if len(hosts) > 256:
        raise ReportError("Отчёт содержит больше 256 узлов.")
    result = []
    for host in hosts:
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        addresses = []
        identities = set()
        for address in host.findall("address"):
            kind = address.get("addrtype")
            if kind == "mac":
                identities.update(network_identity(mac=address.get("addr")).items())
                continue
            if kind not in ("ipv4", "ipv6"):
                continue
            try:
                value = address.attrib["addr"]
                parsed = ip_address(value)
                if "%" in value or kind != f"ipv{parsed.version}":
                    raise ValueError("Unexpected address type")
            except (ValueError, KeyError) as exc:
                raise ReportError("Некорректный IP-адрес в отчёте Nmap.") from exc
            addresses.append(str(parsed))
        if not addresses:
            continue
        ports = {}
        for item in host.findall("ports/port"):
            state = item.find("state")
            protocol = item.get("protocol")
            if state is None or state.get("state") != "open" or protocol not in ("tcp", "udp", "sctp"):
                continue
            number = unsigned(item.get("portid"), 65535)
            service_item = item.find("service")
            name = service_item.get("name", "") if service_item is not None else ""
            method = service_item.get("method") if service_item is not None else None
            ports[protocol, number] = {
                "protocol": protocol,
                "number": number,
                "service": name if SERVICE_NAME.fullmatch(name) else None,
                "method": method if method in ("probed", "table") else None,
            }
        record = {"addresses": list(dict.fromkeys(addresses)), "ports": list(ports.values())}
        for name in host.findall("hostnames/hostname"):
            identities.update(network_identity(hostname=name.get("name")).items())
        if identities:
            record["identities"] = [list(item) for item in sorted(identities)]
        evidence = nmap_roles(host)
        if evidence:
            record["device_roles"] = evidence
        result.append(record)
    finished = root.find("runstats/finished")
    if not hosts and finished is None:
        raise ReportError("В отчёте Nmap отсутствуют узлы и сведения о завершении.")
    return {"hosts": result, "complete": finished is not None and finished.get("exit") == "success"}


def parse_conversations(content, version):
    reader = csv.reader(io.StringIO(content, newline=""), strict=True)
    header = [field.strip().casefold() for field in next(reader, [])]
    required = ("address a", "address b", "packets")
    if any(header.count(field) != 1 for field in required):
        raise ReportError("Ожидается CSV Wireshark с колонками Address A, Address B и Packets.")
    left, right, packet_column = (header.index(field) for field in required)
    nodes = set()
    pairs = {}
    count = 0
    for row in reader:
        if not row:
            continue
        count += 1
        if count > 1024 or len(row) != len(header):
            raise ReportError("Некорректная строка CSV или больше 1024 наблюдений.")
        try:
            addresses = [ip_address(row[index].strip()) for index in (left, right)]
            if any(address.version != version or "%" in str(address) for address in addresses):
                raise ValueError("Unexpected address family or scope")
        except ValueError as exc:
            raise ReportError("Выберите правильную версию IP и отключите разрешение имён в Wireshark.") from exc
        value = row[packet_column].strip()
        if re.fullmatch(r"[0-9]{1,3}(?:,[0-9]{3})+", value):
            value = value.replace(",", "")
        packets = unsigned(value, 10**15 - 1)
        if packets == 0:
            continue
        a, b = sorted(addresses)
        nodes.update((a, b))
        if a != b:
            pairs[a, b] = pairs.get((a, b), 0) + packets
    if count == 0:
        raise ReportError("Таблица соединений Wireshark пуста.")
    return {"nodes": [str(address) for address in sorted(nodes)],
            "edges": [{"a": str(a), "b": str(b), "packets": packets}
                      for (a, b), packets in sorted(pairs.items())]}


def observation_address(value):
    if not isinstance(value, str) or "%" in value or len(value) > 64:
        raise ReportError("Ожидается один IPv4- или IPv6-адрес.")
    try:
        return ip_address(value.strip())
    except ValueError as exc:
        raise ReportError("Некорректный IP-адрес в данных наблюдения.") from exc


def parse_zeek(content):
    nodes = set()
    pairs = {}
    established = []
    lines = [(number, line) for number, line in enumerate(content.split("\n"), 1) if line.strip()]
    if not 1 <= len(lines) <= 1024:
        raise ReportError("Ожидается от 1 до 1024 записей Zeek conn.log.")
    for number, line in lines:
        row = json_document(line)
        if not isinstance(row, dict) or not {"id.orig_h", "id.resp_h"} <= row.keys():
            raise ReportError("Ожидается журнал Zeek conn.log в JSON Lines.")
        src = observation_address(row["id.orig_h"])
        dst = observation_address(row["id.resp_h"])
        counts = (row.get("orig_pkts"), row.get("resp_pkts"))
        if any(n is not None and (type(n) is not int or not 0 <= n < 10**15) for n in counts):
            raise ReportError("Некорректный счётчик пакетов Zeek.")
        nodes.update((src, dst))
        if src == dst:
            continue
        evidence = tcp_evidence(row, src, dst, number)
        if evidence is not None:
            established.append(evidence)
        a, b = sorted((src, dst), key=lambda ip: (ip.version, int(ip)))
        edge = pairs.setdefault((a, b), {"a": str(a), "b": str(b), "packets": 0, "connections": 0})
        edge["connections"] += 1
        if None in counts:
            edge["packets"] = None
        elif edge["packets"] is not None:
            edge["packets"] += sum(counts)
    ordered = sorted(nodes, key=lambda ip: (ip.version, int(ip)))
    return {"nodes": [str(address) for address in ordered], "edges": list(pairs.values()),
            "tcp_evidence": {"rows": len(lines), "established": established}}


def tcp_evidence(row, src, dst, line):
    # Считать направленными только полные свидетельства рукопожатия с однозначным инициатором.
    state, history, port = row.get("conn_state"), row.get("history"), row.get("id.resp_p")
    if (row.get("proto") != "tcp" or src.version != dst.version or state not in TCP_ESTABLISHED
            or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(history, str) or len(history) > 128 or set(history) & {"^", "x", "X"}
            or not TCP_HANDSHAKE.search(history)):
        return None
    return {"src": str(src), "dst": str(dst), "port": port, "state": state, "line": line}


def parse_osquery(content):
    rows = json_document(content)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 1024:
        raise ReportError("Ожидается JSON-массив osquery с данными интерфейсов и ОС.")
    hosts = {}
    identities = {}
    for row in rows:
        if not isinstance(row, dict) or not all(isinstance(row.get(key), str) and 1 <= len(row[key]) <= 192
                                                for key in ("address", "platform", "os_name")):
            raise ReportError("У osquery ожидаются поля address, platform и os_name.")
        address = observation_address(row["address"])
        if address.is_loopback or address.is_unspecified:
            continue
        key = str(address)
        hosts.setdefault(key, set()).update(osquery_roles(row["platform"], row["os_name"]))
        identities.setdefault(key, set()).update(network_identity(row.get("hostname"), row.get("mac")).items())
    if not hosts:
        raise ReportError("В отчёте osquery отсутствуют адреса узлов.")
    results = []
    for address, roles in hosts.items():
        host = {"address": address, "roles": sorted(roles)}
        if identities[address]:
            host["identities"] = [list(item) for item in sorted(identities[address])]
        results.append(host)
    return {"hosts": results}


def parse_capinfos(content):
    # capinfos -T -m -Q -r -c -s выводит имя файла, число пакетов и размер файла.
    rows = [row for row in csv.reader(io.StringIO(content, newline=""), strict=True) if row]
    if len(rows) != 1 or len(rows[0]) != 3 or not rows[0][0]:
        raise ReportError("Ожидается одна строка CSV, экспортированная capinfos без заголовка.")
    _, packets, size = rows[0]
    return {"packets": unsigned(packets, 10**15 - 1), "capture_bytes": unsigned(size, 10**15 - 1)}
