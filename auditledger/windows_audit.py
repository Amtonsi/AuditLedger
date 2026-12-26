"""Оценивает собранные факты Windows и точные правила поставщиков для управляемой инвентаризации."""

import ctypes
import json
import logging
import os
import re
import socket
import subprocess
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from ipaddress import ip_address
from ntpath import basename, normcase, normpath, splitext
from pathlib import Path
from urllib.parse import urlsplit

from . import managed_collectors, windows_platform
from .sources import bdu
from .sources.base import CatalogError, json_document


SECTIONS = {
    "build": "Версия Windows", "servicing": "Обновления CBS", "password_policy": "Пароли и блокировка",
    "firewall": "Брандмауэр", "smb": "SMB", "defender": "Microsoft Defender", "remote_desktop": "RDP",
    "secure_boot": "Secure Boot", "disk_protection": "BitLocker", "uac": "UAC", "hardware": "Оборудование", "services": "Службы",
    "tcp": "TCP-слушатели", "udp": "UDP-сокеты", "system_files": "Системные каталоги и файлы",
    "local_accounts": "Локальные учётные записи", "processes": "Запущенные процессы",
}
SEVERITY = {"critical": "Критический", "high": "Высокий", "medium": "Средний",
            "low": "Низкий", "info": "Информация"}
SECTION_STATUS = {"collected": "Собрано", "partial": "Собрано частично",
                  "unavailable": "Недоступно", "not_applicable": "Неприменимо"}
NATIVE_SECTION_REASON = {
    "firmware_type": "Не удалось определить тип встроенного ПО",
    "secure_boot_variable": "Не удалось прочитать переменную Secure Boot",
    "dism_initialize": "Не удалось запустить DISM",
    "dism_open_session": "Не удалось открыть сеанс DISM",
    "dism_get_packages": "Не удалось получить список пакетов DISM",
    "esu_query": "Не удалось проверить ESU",
    "cbs_reboot": "Не удалось определить, требуется ли перезагрузка CBS",
}
SECTION_REASON = {
    "access_denied": "Windows отказала в чтении через WMI",
    "provider_unavailable": "Провайдер WMI недоступен",
    "timeout": "Истекло время чтения",
    "read_error": "Ошибка при чтении данных",
    **NATIVE_SECTION_REASON,
}
FILE_COLLECTION_STATES = {
    "collected": "Версия получена", "absent": "Файл не найден", "no_version": "Файл без версии", "partial": "Частично",
    "unavailable": "Ошибка чтения", "skipped": "Истекло время сбора", "unreported": "Нет результата запроса",
}
CONFIGURATION_FIXES = {
    "Ожидается завершение обновлений Windows": "Завершите установку обновлений Windows в окно обслуживания. Перезагрузите узел и проверьте его рабочую сборку.",
    "Минимальная длина пароля равна нулю": "Установите в локальной политике или управляющей GPO минимальную длину пароля по политике организации. Проверьте результирующую политику после применения.",
    "Порог блокировки учётных записей отключён": "Установите ненулевой порог блокировки, длительность и время сброса счётчика в управляющей политике. Проверьте результирующие значения.",
    "Разрешено обратимое шифрование паролей": "Отключите обратимое шифрование в управляющей политике и смените пароли учётных записей, к которым оно применялось.",
    "Подпись SMB не обязательна": "Включите обязательную подпись на клиенте и сервере SMB после проверки совместимости.",
    "Разрешён небезопасный гостевой вход SMB": "Запретите небезопасный гостевой вход и переведите клиентов на аутентифицированный доступ.",
    "Сервер SMBv1 включён": "Удалите зависимость от SMBv1 и отключите необязательный компонент SMBv1.",
    "Профиль брандмауэра отключён": "Включите обнаруженный профиль, проверьте входящие правила и оставьте только нужные подключения.",
    "Защита Microsoft Defender в реальном времени отключена": "Включите защиту в реальном времени либо подтвердите активную защиту зарегистрированного антивируса.",
    "Входящий RDP включён без NLA": "Потребуйте NLA для входящего RDP. Если удалённый рабочий стол не используется, отключите его.",
    "Secure Boot отключён": "Проверьте совместимость загрузки и наличие ключа восстановления BitLocker перед включением Secure Boot.",
    "Защита тома BitLocker выключена": "Подтвердите сохранение ключа восстановления и включите либо возобновите защиту тома.",
    "Путь автозапуска службы требует проверки": "Исправьте конфигурацию службы штатным средством поставщика, заключив путь к EXE в кавычки. Проверьте ACL и запуск службы.",
    "В ACL системного каталога есть разрешение записи для широкой группы": "Проверьте эффективные права и восстановите утверждённый ACL каталога с учётом его системного назначения.",
    "Встроенная гостевая учётная запись включена": "Отключите встроенную гостевую учётную запись и подтвердите её состояние в повторном снимке.",
    "Локальная административная учётная запись не требует пароль по флагу политики":
        "Включите требование пароля и обновите секрет в соответствии с политикой для административных учётных записей.",
}
NETWORK_PORTS = {22: "SSH", 135: "RPC Endpoint Mapper", 137: "NetBIOS Name", 138: "NetBIOS Datagram",
                 139: "SMB/NetBIOS", 445: "SMB", 3389: "RDP", 5040: "Connected Devices Platform", 5353: "mDNS", 5355: "LLMNR",
                 5985: "WinRM HTTP", 5986: "WinRM HTTPS"}
PASSWORD_FIELDS = {
    "MinimumPasswordLength": "Минимальная длина, символов",
    "PasswordHistorySize": "История паролей, записей",
    "PasswordComplexity": "Требование сложности (1 = включено)",
    "ClearTextPassword": "Обратимое шифрование (1 = включено)",
    "MaximumPasswordAge": "Максимальный возраст, дней",
    "MinimumPasswordAge": "Минимальный возраст, дней",
    "LockoutBadCount": "Порог блокировки, попыток",
    "LockoutDuration": "Длительность блокировки, минут",
    "ResetLockoutCount": "Сброс счётчика, минут",
}
WINDOWS_PRODUCT = "Windows 10 Version 22H2"
VMWARE_PRODUCT = "VMware Tools"
DOTNET_PRODUCT = "Microsoft .NET Framework 4.8"
APPLICATION_ARCHITECTURES = frozenset({"x86", "x64", "arm64"})
ARCHITECTURE_NAMES = {
    "x86": "x86", "32-bit": "x86", "32-bit systems": "x86", "32-разрядная": "x86",
    "x64": "x64", "amd64": "x64", "64-bit": "x64", "x64-based systems": "x64", "64-разрядная": "x64",
    "arm64": "arm64", "arm64-based systems": "arm64",
}
PRODUCT_ALIASES = {
    "microsoft edge (chromium-based)": "microsoft edge",
    "microsoft edge webview2": "microsoft edge webview2 runtime",
    "среда выполнения microsoft edge webview2 runtime": "microsoft edge webview2 runtime",
    "onedrive for windows": "microsoft onedrive", "onedrive": "microsoft onedrive",
    "wazuh windows agent": "wazuh agent", "wazuh for windows": "wazuh agent", "wazuh-agent": "wazuh agent",
    "microsoft.windows.photos": "microsoft photos",
}
VENDOR_ALIASES = {
    "microsoft corporation": "microsoft", "microsoft corp": "microsoft", "корпорация майкрософт": "microsoft",
    "broadcom inc": "vmware", "broadcom": "vmware", "vmware inc": "vmware",
    "wazuh inc": "wazuh",
    "7-zip": "igor pavlov", "игорь павлов": "igor pavlov", "павлов игорь": "igor pavlov", "ipavlov": "igor pavlov",
    "sqlite development team": "sqlite", "hipp wyrick company inc": "sqlite", "hipp wyrick & company inc": "sqlite",
}
OS_PRODUCTS = {WINDOWS_PRODUCT.lower(), (WINDOWS_PRODUCT + " for x64-based Systems").lower(), DOTNET_PRODUCT.lower()}
ASSIGNMENT_BASIS = {
    "windows_build": "Сборка и архитектура Windows",
    "installed_package": "Зарегистрированный пакет",
    "registered_appx_binary": "Версия файла зарегистрированного AppX",
    "system_file": "Версия контрольного системного файла",
    "observed_file": "Метаданные найденного файла",
}
APPLICABILITY_LABELS = {
    "confirmed": "Подтверждено", "probable": "Вероятно", "insufficient": "Недостаточно данных",
    "not_applicable": "Неприменимо",
}
# Broadcom VMSA-2026-0011, раздел 3u.
VERIFIED_PROCESS_COMPONENTS = {"CVE-2026-123918": "vgauthservice.exe"}
# 7za.exe не содержит графического интерфейса и обработчиков SquashFS и RAR. CAB и XZ поддерживаются.
# https://github.com/ip7z/7zip/blob/26.01/DOC/readme.txt
SEVEN_ZIP_ALONE_EXCLUSIONS = frozenset({"CVE-2023-40481", "CVE-2026-104086", "CVE-2026-130067", "CVE-2026-58052"})
# CVE-2022-21227 относится к обёртке npm sqlite3. CVE-2026-51303 отклонён.
SQLITE_EXCLUSIONS = frozenset({"CVE-2022-21227", "CVE-2026-51303"})
# Варианты продуктов проверены по данным издателя о применимости.
WINDOWS_PLATFORM_EXCLUSIONS = {
    "CVE-2025-21402": {
        "product": "microsoft onenote",
        "reason": "Матрица применимости Microsoft перечисляет только OneNote и Office для macOS.",
        "source": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2025-Jan",
    },
    "CVE-2025-29822": {
        "product": "microsoft onenote",
        "reason": "Диапазон Microsoft OneNote в записи CVE относится к macOS. Для OneNote 2016 указаны отдельные условия.",
        "source": "https://www.cve.org/CVERecord?id=CVE-2025-29822",
    },
}
ACCOUNT_FLAGS = ("enabled", "locked", "password_required", "password_changeable", "password_expires_flag",
                 "has_profile", "profile_loaded", "admin_group")
ACCOUNT_TIMES = ("password_last_set", "password_expires", "account_expires", "last_logon")


def _sample_fields(name, entry):
    """Read the original double envelope without modifying the archived document."""
    status, value = entry.get("status"), entry.get("value")
    if (name == "system_files" and status in ("collected", "partial") and isinstance(value, dict)
            and value.keys() == {"status", "value"} and value["status"] in ("collected", "partial")):
        inner = value["value"]
        if isinstance(inner, dict) and all(isinstance(inner.get(key), list)
                                           and all(isinstance(row, dict) for row in inner[key])
                                           for key in ("files", "folders")):
            return ("partial" if value["status"] == "partial" else status), inner
    return status, value


def section_value(sections, name):
    entry = sections.get(name)
    if not isinstance(entry, dict):
        return {}
    _, value = _sample_fields(name, entry)
    return value if isinstance(value, dict) else {}


def normalize_accounts(data):
    accounts = []
    for item in data.get("accounts", []):
        account = dict(item)
        for name in ACCOUNT_FLAGS:
            if type(account.get(name)) is not bool:
                account[name] = None
        for name in ACCOUNT_TIMES:
            if not isinstance(account.get(name), str):
                account[name] = None
        for name in ("builtin_rid", "account_type"):
            if type(account.get(name)) is not int:
                account[name] = None
        accounts.append(account)
    return {**data, "accounts": accounts}


def severity(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score else "info"


def port_rows(sections, asset):
    rows = []
    target = ip_address(asset)
    for name in ("tcp", "udp"):
        for row in section_value(sections, name).get("entries", [])[:4096]:
            if not isinstance(row, dict) or type(row.get("port")) is not int or not 0 < row["port"] <= 65535:
                continue
            try:
                bind = ip_address(row.get("ip", ""))
            except ValueError:
                continue
            rows.append({**row, "protocol": name.upper(), "local_only": bind.is_loopback,
                         "eligible": bind == target or (bind.is_unspecified and bind.version == target.version)})
    return rows


def reachability(asset, rows):
    ports = sorted({row["port"] for row in rows if row["eligible"] and row["protocol"] == "TCP"})[:128]

    def connect(port):
        try:
            with socket.create_connection((asset, port), timeout=0.7):
                return "reachable"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "unconfirmed"

    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(zip(ports, pool.map(connect, ports), strict=True))


def describe_ports(sections, asset, *, probe=True):
    rows = port_rows(sections, asset)
    tested = reachability(asset, rows) if probe else {}
    smb = section_value(sections, "smb")
    rdp = section_value(sections, "remote_desktop")
    for row in rows:
        port = row["port"]
        network = row["protocol"] == "TCP" and row.pop("eligible")
        row.pop("eligible", None)
        state = "local" if row["local_only"] else tested.get(port, "unconfirmed") if network else "unverified"
        level, note = "info", "Доступность не определялась из других сетей."
        if state == "local":
            note = "Привязка к loopback. Доступ с сервера по адресу ВМ не проверяется."
        elif state == "reachable":
            level, note = "medium", "TCP доступен с сервера аудита. Проверьте необходимость доступа между сегментами."
            if port in (139, 445) and smb.get("server_sign") is False:
                level, note = "high", "SMB доступен с сервера аудита. Обязательная подпись сервера отключена."
            elif port == 3389 and rdp.get("nla") is False:
                level, note = "high", "RDP доступен с сервера аудита. NLA отключена."
            elif port == 22:
                note = "SSH доступен с сервера аудита. Интерфейс удалённого администрирования требует ограничения источников."
            elif port == 5040 and "CDPSvc" in row.get("services", []):
                note = "Служба подключённых устройств доступна с сервера аудита. Проверьте необходимость входящего доступа."
        elif row["protocol"] == "TCP" and port in (139, 445) and smb.get("server_sign") is False:
            level, note = "medium", "SMB слушает на узле, обязательная подпись отключена. Доступ с сервера не подтверждён."
        elif row["protocol"] == "UDP" and port in (137, 138, 5353, 5355):
            level, note = "low", "Локальный сокет протокола обнаружения. Проверьте необходимость в сегменте."
        elif state == "refused":
            note = "TCP-соединение отклонено с сервера аудита."
        row.update(service=NETWORK_PORTS.get(port, ""), reachability=state, severity=level, explanation=note)
    return rows


def findings(sections):
    result = []

    def add(level, title, evidence):
        result.append({"severity": level, "title": title, "evidence": evidence,
                       "remediation": CONFIGURATION_FIXES[title]})

    servicing = section_value(sections, "servicing")
    if servicing.get("reboot_pending"):
        add("high", "Ожидается завершение обновлений Windows", "CBS: RebootPending. Сверьте рабочую сборку после перезагрузки.")
    values = section_value(sections, "password_policy").get("values", {})
    if values.get("MinimumPasswordLength") == 0:
        add("high", "Минимальная длина пароля равна нулю", "Параметр MinimumPasswordLength = 0 в результирующей политике.")
    if values.get("LockoutBadCount") == 0:
        add("medium", "Порог блокировки учётных записей отключён", "LockoutBadCount = 0.")
    if values.get("ClearTextPassword") == 1:
        add("high", "Разрешено обратимое шифрование паролей", "ClearTextPassword = 1.")
    smb = section_value(sections, "smb")
    if smb.get("server_sign") is False or smb.get("client_sign") is False:
        add("medium", "Подпись SMB не обязательна", f"Сервер: {smb.get('server_sign')}, клиент: {smb.get('client_sign')}.")
    if smb.get("guest") is True:
        add("medium", "Разрешён небезопасный гостевой вход SMB", "EnableInsecureGuestLogons = true.")
    if smb.get("smb1") is True:
        add("high", "Сервер SMBv1 включён", "EnableSMB1Protocol = true.")
    for profile in section_value(sections, "firewall").get("profiles", []):
        if profile.get("enabled") is False:
            add("high", "Профиль брандмауэра отключён", str(profile.get("name", "")))
    if section_value(sections, "defender").get("realtime") is False:
        add("medium", "Защита Microsoft Defender в реальном времени отключена", "Проверка Get-MpComputerStatus.")
    if section_value(sections, "remote_desktop").get("enabled") is True and section_value(sections, "remote_desktop").get("nla") is False:
        add("high", "Входящий RDP включён без NLA", "Параметры локального узла Windows.")
    if section_value(sections, "secure_boot").get("enabled") is False:
        add("low", "Secure Boot отключён", "Проверка Confirm-SecureBootUEFI.")
    for volume in section_value(sections, "disk_protection").get("volumes", []):
        if volume.get("protection") == "Off":
            add("low", "Защита тома BitLocker выключена", str(volume.get("volume", "")))
    for service in section_value(sections, "services").get("entries", []):
        if service.get("unquoted_path") and service.get("startup") == "Auto":
            add("medium", "Путь автозапуска службы требует проверки", str(service.get("name", "")) + " · " + str(service.get("binary", "")))
    for folder in section_value(sections, "system_files").get("folders", []):
        if folder.get("broad_write") and not folder["path"].lower().endswith("\\temp"):
            add("medium", "В ACL системного каталога есть разрешение записи для широкой группы",
                folder["path"] + " · " + ", ".join(folder["broad_write"]))
    accounts = section_value(sections, "local_accounts").get("accounts", [])
    for account in accounts:
        if account.get("enabled") is True and account.get("builtin_rid") == 501:
            add("high", "Встроенная гостевая учётная запись включена", account["name"])
        if account.get("enabled") is True and account.get("admin_group") and account.get("password_required") is False:
            add("high", "Локальная административная учётная запись не требует пароль по флагу политики",
                account["name"] + " · PasswordRequired = false. Фактический пароль не определялся.")
    return result


def collect(profile, candidate, host, *, inventory=None):
    def reader(script):
        if profile.transport == "winrm":
            return managed_collectors.read_winrm(profile, candidate, script=script)
        return managed_collectors.read_ssh(profile, candidate, "windows", script=script)

    return collect_sections(reader, candidate["asset"], host, inventory=inventory)


def _complete_hardware(value):
    def size(number):
        return type(number) is int and 0 < number < 2**64

    processors, disks, interfaces = (value.get(key) for key in ("processors", "disks", "interfaces"))
    if (not size(value.get("memory")) or not isinstance(processors, list) or not processors
            or not all(isinstance(cpu, dict) for cpu in processors)):
        return False
    if not isinstance(disks, list) or not all(isinstance(d, dict) and size(d.get("size")) for d in disks):
        return False
    return isinstance(interfaces, list) and all(
        isinstance(nic, dict) and type(nic.get("dhcp")) is bool
        and isinstance(nic.get("addresses"), list) and all(isinstance(ip, str) for ip in nic["addresses"])
        for nic in interfaces
    )


def process_sample(section, value):
    total = value.get("total")
    if type(total) is not int or not 0 <= total < 2**64:
        return section  # Other collectors may use a format without a process count.
    rows = value.get("entries")
    if not isinstance(rows, list):
        return {**section, "status": "partial"}
    listed = len(rows) == total and value.get("enumeration", "complete") == "complete"
    entries, missing, inapplicable = [], [], []
    for row in rows:
        if not isinstance(row, dict):
            listed = False
            entries.append(row)
            continue
        pid, path = row.get("pid"), row.get("path")
        if type(pid) is not int or not 0 <= pid < 2**32:
            listed, pid = False, None
        if isinstance(path, str) and path.strip():
            status = "collected"
        elif pid in (0, 4):
            status = "not_applicable"
            inapplicable.append(pid)
        else:
            status = "unavailable"
            missing.append(pid)
        entries.append({**row, "path_status": status})
    return {**section, "status": "collected" if listed and not missing else "partial", "value": {
        **value, "entries": entries, "enumeration": "complete" if listed else "partial",
        "missing_executable_path": missing, "executable_path_not_applicable": inapplicable,
    }}


_SECTION_TABLES = {
    "local_accounts": ("accounts",), "services": ("entries",), "processes": ("entries",),
    "tcp": ("entries",), "udp": ("entries",), "system_files": ("folders", "files"),
    "firewall": ("profiles",), "disk_protection": ("volumes",),
}


def _section_rows(key, status, value):
    """Keep readable rows even if another provider result is malformed."""
    for field in _SECTION_TABLES.get(key, ()):
        if key != "local_accounts" and field not in value:
            continue
        rows = value.get(field)
        if isinstance(rows, list) and all(isinstance(row, dict) for row in rows):
            continue
        valid = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
        value = {**value, field: valid}
        status = "partial"
        if key == "processes" and "total" in value:
            value["enumeration"] = "partial"
    if key == "processes" and "total" in value:
        if type(value["total"]) is not int or not 0 <= value["total"] < 2**64:
            return "partial", {**value, "enumeration": "partial"}
        sample = process_sample({"status": status, "value": value}, value)
        # RPC may have enumerated a restricted set even if all returned paths are known.
        return ("partial" if status == "partial" else sample["status"]), sample["value"]
    return status, value


def normalize_sections(document, *, role=None, agentless=False):
    sections = {}
    for key in SECTIONS.keys() & document.keys():
        entry = document[key]
        if not isinstance(entry, dict):
            continue
        status, value = _sample_fields(key, entry)
        reason = entry.get("reason")
        if status in ("collected", "partial") and isinstance(value, dict):
            # Archived process rows retain their original positions for PID coverage.
            if agentless or key != "processes":
                status, value = _section_rows(key, status, value)
            if key == "hardware" and status == "collected" and not _complete_hardware(value):
                status = "partial"
            sections[key] = {"status": status, "value": normalize_accounts(value) if key == "local_accounts" else value}
        elif status == "unavailable":
            sections[key] = {"status": "unavailable"}
        elif status == "not_applicable" and (key == "secure_boot" or
                                             key == "local_accounts" and role == "domain_controller"):
            sections[key] = {"status": "not_applicable"}
        if key not in sections or not isinstance(reason, str) or reason not in SECTION_REASON:
            continue
        if reason in NATIVE_SECTION_REASON:
            if status != "unavailable":
                continue
            # Native Windows diagnostics may be a signed HRESULT or an unsigned DWORD.
            code = entry.get("code")
            if type(code) is int and -(2**31) <= code < 2**32:
                sections[key]["code"] = code
        sections[key]["reason"] = reason
    return sections


def mark_inapplicable_sections(sections, platform):
    if platform is None:
        return
    # CBS, UAC и BitLocker появились в поколении Vista.
    if platform.build[0] < 6:
        for name in ("servicing", "uac", "disk_protection"):
            sections[name] = {"status": "not_applicable"}
    # Windows использует безопасную загрузку UEFI начиная с Windows 8.
    if platform.build[:2] < (6, 2) and sections.get("secure_boot", {}).get("status") == "unavailable":
        sections["secure_boot"] = {"status": "not_applicable"}


def registry_sample(name, section, *, xp, legacy_sample=False):
    """Assess the observed flags without claiming more coverage than the source supplied."""
    value = section.get("value")
    if section.get("status") not in ("partial", "collected") or not isinstance(value, dict):
        return section
    if name == "smb":
        required = ("server_sign", "client_sign")
        extra = any(type(value.get(key)) is bool for key in ("smb1", "guest"))
    else:
        required = ("enabled",) if xp else ("enabled", "nla")
        extra = False
        if xp:
            value = {**value, "nla": "not_applicable"}
    missing = [field for field in required if type(value.get(field)) is not bool]
    if len(missing) == len(required) and not extra:
        unavailable = {**section, "status": "unavailable"}
        unavailable.pop("value")
        return unavailable
    # XP archives used partial as a placeholder pending validation of the supported flags.
    partial = section["status"] == "partial" and not legacy_sample
    return {**section, "status": "partial" if partial or missing else "collected",
            "value": {**value, "missing": missing}}


def build_section(section, report):
    fields = {key: report[source] for key, source in (
        ("build", "build"), ("version", "release"), ("service_pack", "service_pack"), ("revision", "revision")
    ) if report.get(source) not in (None, "")}
    if section is None:
        return {"status": "partial", "value": fields}
    if section["status"] not in ("partial", "collected"):
        return section
    observed = section["value"]
    display, header = observed.get("display_version"), report.get("display_version")
    if (isinstance(display, str) and display.strip() and isinstance(header, str) and header.strip()
            and display.strip().upper() != header.strip().upper()):
        return {**section, "status": "partial"}
    for key, expected in fields.items():
        actual = observed.get(key)
        if actual is None:
            continue
        if key == "build" and type(actual) is int:
            actual = str(actual)
        if type(actual) is not type(expected) or actual != expected:
            return {**section, "status": "partial"}
    # An explicit null indicates an unknown value from this provider.
    return {**section, "value": {**fields, **observed}}


def complete_agentless_sections(documents, inventory):
    platform = windows_platform.from_report(inventory) if inventory else None
    sections = {}
    for document in documents:
        sections.update(normalize_sections(document, role=platform.role if platform else None, agentless=True))
    xp = bool(platform and platform.build[0] < 6)
    for name in ("smb", "remote_desktop"):
        if name in sections:
            sections[name] = registry_sample(name, sections[name], xp=xp)
    if platform:
        sections["build"] = build_section(sections.get("build"), inventory)
        if platform.role == "domain_controller":
            sections.setdefault("local_accounts", {"status": "not_applicable"})
    result = {name: sections.get(name, {"status": "unavailable"}) for name in SECTIONS}
    mark_inapplicable_sections(result, platform)
    return result


def collect_sections(reader, asset, host, *, probe_ports=True, inventory=None):
    documents = []
    for script in (managed_collectors.WINDOWS_AUDIT, managed_collectors.WINDOWS_SYSTEM, managed_collectors.WINDOWS_ACCOUNTS):
        try:
            status, raw = reader(script)
            if status != "collected" or not raw:
                continue
            document = json_document(raw)
            if not isinstance(document, dict) or str(document.get("host", "")).casefold() != host.casefold():
                continue
            documents.append(document)
        except (CatalogError, subprocess.TimeoutExpired, OSError, UnicodeError, TypeError, ValueError):
            continue
    sections = complete_agentless_sections(documents, inventory)
    return {"sections": sections, "ports": describe_ports(sections, asset, probe=probe_ports), "findings": findings(sections)}


def versions(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,10}){1,3}", value):
        return None
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (4-len(parts))


def windows_version_rows(affected, platform, names):
    name = str(affected.get("product", ""))
    if platform and name.strip().casefold() not in names:
        return ()
    if publisher(affected.get("vendor")) != "microsoft":
        return ()
    platforms = [name.strip().casefold() for name in affected.get("platforms", [])]
    if platform:
        if platforms and not any(label in names or label in ("windows", "microsoft windows")
                                 or platform_architecture(label) == platform.architecture
                                 for label in platforms):
            return ()
        # Для выпусков без архитектуры в имени продукта требуется явный
        # уточняющий признак, если каталог перечисляет архитектуры отдельно.
        arches = {arch for label in platforms if (arch := platform_architecture(label))}
        if arches and platform.architecture not in arches:
            return ()
    elif (name not in (WINDOWS_PRODUCT, WINDOWS_PRODUCT + " for x64-based Systems")
          or not any("x64" in label for label in platforms) and "x64" not in name):
        return ()
    return affected.get("versions", [])


def windows_rules(affected, installed, platform):
    names = platform.names() if platform else ()
    yield from version_rules(windows_version_rows(affected, platform, names), installed)


def version_rules(rows, installed):
    for row in rows:
        lower = versions(row.get("version"))
        if lower is None:
            continue
        base_status = row.get("status", "unknown")
        until = row.get("lessThan") or row.get("lessThanOrEqual")
        if until is None:
            if lower == installed:
                yield base_status, 2, {"from": row["version"], "until": row["version"], "inclusive": True,
                                       "exact": True}, False
            continue
        upper = versions(until)
        if upper is None:
            continue
        inclusive = "lessThanOrEqual" in row
        if upper[:3] != installed[:3] or installed < lower or installed > upper or (installed == upper and not inclusive):
            continue
        changes = {}
        transitions = row.get("changes", [])
        for change in transitions if isinstance(transitions, list) else [None]:
            at = versions(change.get("at")) if isinstance(change, dict) else None
            status = change.get("status", "unknown") if isinstance(change, dict) else "unknown"
            if (at is None or not lower <= at <= upper or not inclusive and at == upper
                    or status not in ("affected", "unaffected", "unknown")
                    or at in changes and changes[at][1] != status):
                yield "unknown", 1, {"from": row["version"], "until": until, "inclusive": inclusive}, True
                break
            changes[at] = (change["at"], status)
        else:
            changes.setdefault(lower, (row["version"], base_status))
            current = max(at for at in changes if at <= installed)
            start, status = changes[current]
            later = min((at for at in changes if at > installed), default=None)
            yield status, 1, {"from": start, "until": changes[later][0] if later else until,
                              "inclusive": inclusive and later is None}, bool(row.get("changes"))


@lru_cache(maxsize=2)
def windows_range_library(path):
    library = ctypes.CDLL(path)
    library.audit_windows_ranges_v1.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    library.audit_windows_ranges_v1.restype = ctypes.c_void_p
    library.audit_windows_ranges_free_v1.argtypes = [ctypes.c_void_p]
    library.audit_windows_ranges_free_v1.restype = None
    return library


def native_windows_rules(path, installed, groups):
    # Развёртывание определяет путь к библиотеке. Пакеты и входные данные узла предоставляют только данные диапазонов.
    if not path or not groups or not Path(path).is_absolute():
        return None
    unique = []
    positions = {}
    single_ranges = {}
    for key, rows in groups.items():
        # Опубликованный диапазон сборок часто используется многими CVE. Передавать его в Rust один раз.
        position = len(unique)
        if len(rows) == 1 and "changes" not in rows[0]:
            row = rows[0]
            signature = (row.get("version"), row.get("status", "unknown"),
                         row.get("lessThan"), row.get("lessThanOrEqual"))
            if all(value is None or isinstance(value, str) for value in signature):
                position = single_ranges.setdefault((signature, "lessThanOrEqual" in row), position)
        if position == len(unique):
            unique.append(rows)
        positions[key] = position
    payload = json.dumps({"installed": installed, "groups": unique},
                         separators=(",", ":")).encode()
    if len(payload) > 8 * 1024**2:
        return None
    try:
        library = windows_range_library(path)
        response = library.audit_windows_ranges_v1(payload, len(payload))
        if not response:
            raise ValueError("Rust library rejected the range batch")
        try:
            result = json.loads(ctypes.string_at(response))
        finally:
            library.audit_windows_ranges_free_v1(response)
        if not isinstance(result, list) or len(result) != len(unique) or not all(isinstance(group, list) for group in result):
            raise ValueError("Invalid Windows range batch")
        logging.getLogger(__name__).debug("Windows ranges evaluated by Rust groups=%d unique=%d", len(groups), len(unique))
        return {key: result[position] for key, position in positions.items()}
    except (AttributeError, OSError, ValueError):
        logging.getLogger(__name__).warning("Rust Windows ranges unavailable, using built-in evaluator")
        return None


def windows_rule_choice(rules):
    precision = max((row[1] for row in rules), default=0)
    specific = [row for row in rules if row[1] == precision]
    return specific[0] if len({row[0] for row in specific}) == 1 else None


def windows_range(affected, installed, platform=None):
    choice = windows_rule_choice(list(windows_rules(affected, installed, platform)))
    return choice[2] if choice and choice[0] == "affected" else None


def catalog_revisions(db, *, selected=None):
    # Явно пустой выбор означает, что запуск начался без опубликованных каталогов.
    active = selected is None
    selected = selected or {}
    rows = db.execute("""
        SELECT s.name, r.id::text, r.coverage, r.record_count, r.content_sha256, r.revision_label
        FROM catalog_sources s JOIN catalog_revisions r ON r.source = s.name
          AND r.id = CASE WHEN %s THEN s.active_revision
                          WHEN s.name = 'cve' THEN %s::uuid ELSE %s::uuid END
        WHERE s.name IN ('cve', 'bdu')
    """, (active, selected.get("cve"), selected.get("bdu"))).fetchall()
    return {row["name"]: row for row in rows}


def publisher(value):
    name = re.sub(r",", "", str(value or "")).strip().rstrip(".").casefold()
    if name in ("cn=microsoft corporation o=microsoft corporation l=redmond s=washington c=us",
                "cn=microsoft windows o=microsoft corporation l=redmond s=washington c=us"):
        return "microsoft"
    return VENDOR_ALIASES.get(name, name)


def product_key(value):
    name = str(value or "").strip().casefold()
    return PRODUCT_ALIASES.get(name, name)


def product_version(value):
    match = re.fullmatch(r"v?([0-9.]+)(?: build-[0-9]+|\+[a-z0-9-]+(?:\.[a-z0-9-]+)*)?",
                         str(value or "").strip(), re.I)
    return versions(match[1]) if match else None


def observed_version(value):
    version = product_version(value)
    return version if version and any(version) else None


def cached_binary(path):
    folders = normcase(normpath(path)).split("\\")
    if "windows.old" in folders or "softwaredistribution" in folders or "package cache" in folders:
        return True
    return any(parts in (["windows", "winsxs"], ["windows", "installer"], ["windows", "servicing"])
               for parts in (folders[index:index+2] for index in range(len(folders)-1)))


def standalone_executable(path):
    normalized = normcase(normpath(path))
    if not re.match(r"^[a-z]:\\", normalized) or cached_binary(normalized):
        return False
    directories = set(normalized.split("\\")[:-1])
    name, extension = splitext(basename(normalized))
    maintenance = r"(?:setup|update(?:r|service)?|installer)(?:[-_]?[0-9]+(?:\.[0-9]+)*)?$"
    return (extension in (".exe", ".com", ".scr") and not directories.intersection({"windows", "windowsapps"})
            and not any(re.search(maintenance, part) for part in directories | {name}))


def catalog_file_evidence(product, entry):
    path = entry.get("reference", "")
    if cached_binary(path):
        return False
    filename = basename(normcase(path))
    if product == "microsoft edge":
        return filename == "msedge.exe"
    if product == "microsoft sql server":
        # Windows поставляет устаревшие клиентские DLL с тем же PE ProductName, что и сервер.
        return filename == "sqlservr.exe"
    if product == "sqlite":
        # Windows обслуживает собственную сборку через накопительные обновления.
        return filename != "winsqlite3.dll"
    return True


def component_evidence(item, identifiers):
    name, vendor = product_key(item["name"]), publisher(item.get("vendor"))
    if name == "vmware tools" and identifiers and all(code in VERIFIED_PROCESS_COMPONENTS for code in identifiers):
        executables = {VERIFIED_PROCESS_COMPONENTS[code] for code in identifiers}
        evidence = item.get("evidence", [])
        if evidence:
            proven = [entry for entry in evidence if entry.get("source") != "files"
                      or basename(normcase(entry.get("reference", ""))) in executables]
            return {**item, "evidence": proven} if proven else None
    if name == "sqlite" and identifiers and all(code in SQLITE_EXCLUSIONS for code in identifiers):
        return None
    if name == "sqlite" and identifiers and set(identifiers) == {"CVE-2026-119586"}:
        # Издатель ограничивает проблему командой CLI .recover вне основной библиотеки.
        # https://www.sqlite.org/cves.html
        excluded = {"sqlite3.dll", "winsqlite3.dll"}
    elif (name == "7-zip" and vendor == "igor pavlov" and identifiers
          and all(code in SEVEN_ZIP_ALONE_EXCLUSIONS for code in identifiers)):
        excluded = {"7za.exe"}
    else:
        return item
    evidence = item.get("evidence", [])
    compatible = [entry for entry in evidence
                  if entry.get("source") != "files" or basename(normcase(entry.get("reference", ""))) not in excluded]
    return {**item, "evidence": compatible} if compatible else None


def application_targets(report):
    targets = defaultdict(dict)
    platform = windows_platform.from_report(report)
    system_names = OS_PRODUCTS | (platform.names() if platform else set())
    registered = {(product_key(item["name"]), publisher(item.get("vendor")))
                  for item in report.get("software", []) if item.get("kind") in ("application", "appx")
                  and observed_version(item.get("version"))}
    for item in report.get("software", []):
        name, vendor, version = product_key(item["name"]), publisher(item.get("vendor")), observed_version(item.get("version"))
        if (not name or not vendor or not version or name in system_names or item.get("kind") == "service"
                or "windows" in name and ("operating system" in name or "операционная система" in name)):
            continue
        if item.get("kind") == "file":
            sources = item.get("evidence", [])
            evidence = [entry for entry in sources if catalog_file_evidence(name, entry)]
            if (name, vendor) in registered:
                # Фактический исполняемый файл может сосуществовать с зарегистрированной копией другой версии.
                evidence = [entry for entry in evidence if standalone_executable(entry.get("reference", ""))]
            if (sources or (name, vendor) in registered or name == "microsoft edge") and not evidence:
                continue
            item = {**item, "evidence": evidence}
        key = vendor, version
        current = targets[name].get(key)
        if current is None:
            targets[name][key] = item
        else:
            if current.get("kind") == "file" and item.get("kind") != "file":
                current, item = item, current
            extra = [entry for entry in item.get("evidence", [])
                     if (evidence_architecture(entry) or name in ("7-zip", "sqlite"))
                     and entry not in current.get("evidence", [])]
            targets[name][key] = {**current, "evidence": current.get("evidence", []) + extra} if extra else current
    return targets


def catalog_names(report):
    platform = windows_platform.from_report(report)
    names = set(application_targets(report))
    if platform:
        names |= platform.names()
        if platform.product == WINDOWS_PRODUCT:
            names.add(DOTNET_PRODUCT.lower())
    return names | {alias for alias, name in PRODUCT_ALIASES.items() if name in names}


def system_catalog_status(report, revisions):
    if not revisions:
        return "catalog_unavailable"
    platform = windows_platform.from_report(report)
    if not platform:
        return "platform_unidentified"
    return "explicit_rules_only" if platform.installed else "insufficient_version_evidence"


SYSTEM_CATALOG_LABELS = {
    "catalog_unavailable": "Редакции БДУ и CVE для проверки системы недоступны.",
    "platform_unidentified": "AuditLedger не связал сведения о Windows с профилем системной оценки.",
    "insufficient_version_evidence": "Для оценки системных уязвимостей по версиям не хватает точной ревизии Windows.",
    "explicit_rules_only": "Системные уязвимости проверены по явным условиям версии и платформы доступных правил.",
}


def published_catalog(db, source, names):
    if "cve" not in source:
        return []
    return db.execute("""
        WITH hits AS MATERIALIZED (
            SELECT DISTINCT revision_id, external_id
            FROM catalog_cve_product_names
            WHERE revision_id = %s AND product = ANY(%s::text[])
        )
        SELECT hits.external_id, record.normalized->'containers' AS containers
        FROM hits
        JOIN LATERAL (
            SELECT normalized
            FROM catalog_records
            WHERE revision_id = hits.revision_id AND external_id = hits.external_id
              AND normalized->>'state' = 'PUBLISHED'
            -- Keep the lookup keyed by each hit instead of scanning the entire catalog.
            OFFSET 0
        ) AS record ON true
    """, (source["cve"]["id"], sorted(names))).fetchall()


def evidence_architecture(entry):
    architecture = entry.get("architecture")
    if architecture in APPLICATION_ARCHITECTURES:
        return architecture
    if entry.get("source") == "appx":
        package = entry.get("reference", "").split("_")
        if len(package) == 5 and observed_version(package[1]) and package[2].lower() in APPLICATION_ARCHITECTURES:
            return package[2].lower()
    return None


def application_architectures(item):
    return {arch for entry in item.get("evidence", []) if (arch := evidence_architecture(entry))}


def platform_architecture(value):
    label = value.strip().casefold()
    if label in ARCHITECTURE_NAMES:
        return ARCHITECTURE_NAMES[label]
    if "windows" in label:
        arch = re.search(r"\b(?:arm64|amd64|x64|x86|32-bit|64-bit)\b", label)
        if arch:
            return ARCHITECTURE_NAMES[arch[0]]
    return None


def application_range(affected, version, *, wanted="affected", architectures=()):
    platforms = [str(platform).strip().casefold() for platform in affected.get("platforms", [])]
    allowed = {arch for platform in platforms if (arch := platform_architecture(platform))}
    unrestricted = not platforms or any(
        ("windows" in platform and not platform_architecture(platform)) or platform in ("all", "any", "not applicable")
        for platform in platforms)
    applicable = set(architectures) & allowed
    if not unrestricted and not applicable:
        return None
    found = []
    for row in affected.get("versions", []):
        if row.get("versionType") not in (None, "semver", "custom"):
            continue
        raw_lower = row.get("version")
        qualifier = re.fullmatch(r"([0-9]+(?:\.[0-9]+){1,3})\s*\((x86|x64|arm64)\)",
                                 str(raw_lower).strip(), re.I)
        narrowed = set() if unrestricted else applicable
        if qualifier:
            variant = qualifier[2].lower()
            if variant not in architectures or (not unrestricted and variant not in applicable):
                continue
            narrowed = {variant}
            raw_lower = qualifier[1]
        lower = product_version(raw_lower)
        raw_upper = row.get("lessThan") or row.get("lessThanOrEqual")
        inclusive = "lessThanOrEqual" in row
        if not raw_upper and isinstance(raw_lower, str):
            bound = re.fullmatch(r"(<|<=)\s*([0-9]+(?:\.[0-9]+){1,3})", raw_lower.strip())
            if bound:
                inclusive, raw_upper, raw_lower = bound[1] == "<=", bound[2], "0"
        if raw_upper:
            if raw_lower == "0":
                lower = (0, 0, 0, 0)
            upper = product_version(raw_upper)
            lower_wildcard = re.fullmatch(r"([0-9]+)\.x\.x(?:\.x)?", str(raw_lower).lower())
            if lower is None and product_key(affected.get("product")) == "vmware tools" and lower_wildcard:
                lower = (int(lower_wildcard[1]), 0, 0, 0)
                if version[0] != lower[0]:
                    continue
            if lower is None or upper is None or not lower <= version <= upper or (version == upper and not inclusive):
                continue
        elif lower != version:
            continue
        changes = [(product_version(change.get("at")), change.get("status")) for change in row.get("changes", [])]
        if any(point is None for point, _ in changes):
            return None
        latest = max(((point, state) for point, state in changes if point <= version),
                     key=lambda item: item[0], default=None)
        state = latest[1] if latest else row.get("status")
        if state != wanted:
            return None
        rule = {"from": raw_lower, "until": raw_upper or raw_lower, "inclusive": inclusive or not raw_upper,
                "exact": not raw_upper}
        if narrowed:
            rule["architectures"] = sorted(narrowed)
        found.append(rule)
    return found[0] if found else None


def application_bounds(affected, version, architectures, exceptions):
    generic = application_range(affected, version)
    if generic and any(application_range(row, version, wanted="unaffected") for row in exceptions):
        return []
    variants = []
    for architecture in sorted(architectures):
        bound = application_range(affected, version, architectures=(architecture,))
        if bound and not any(application_range(row, version, wanted="unaffected", architectures=(architecture,))
                             for row in exceptions):
            variants.append({**bound, "architectures": [architecture]})
    if generic and len(variants) == len(architectures):
        return [generic]
    return variants


def application_assignment(item, appx_paths, affected, cna):
    kind = item.get("kind", "application")
    basis = "installed_package"
    evidence = item.get("evidence", [])
    if kind == "file" or evidence and all(entry.get("source") == "files" for entry in evidence):
        basis = "observed_file"
        if any(any(segment in appx_paths for segment in normcase(normpath(evidence["reference"])).split("\\"))
               for evidence in item.get("evidence", []) if evidence.get("reference")):
            basis = "registered_appx_binary"
    conditional = bool(cna.get("configurations") or affected.get("modules") or affected.get("programRoutines")
                       or affected.get("programFiles") or product_key(item["name"]) == "sqlite")
    return {"basis": basis, "conditional": conditional}


def version_evidence(item):
    evidence = {}
    for entry in item.get("evidence", []):
        source = entry.get("source")
        if source:
            architecture = evidence_architecture(entry)
            row = {**entry, "version": item["version"]}
            if architecture:
                row["architecture"] = architecture
            key = source, architecture
            if key not in evidence or (evidence[key].get("previous_pass") and not row.get("previous_pass")):
                evidence[key] = row
    return list(evidence.values())


def finding_applicability(item):
    assignment = item.get("assignment") or {}
    evidence = item.get("version_evidence") or []
    if evidence and all(entry.get("previous_pass") for entry in evidence):
        status, reason = "probable", "Версия наблюдалась в предыдущем проходе. Нужна актуальная версия файла."
    elif item.get("oval_id"):
        status, reason = "confirmed", "Правило OVAL подтвердило применимость по контрольным фактам."
    elif assignment.get("conditional"):
        status, reason = "probable", "Версия соответствует правилу. Требуется проверка дополнительных условий поставщика."
    elif assignment.get("basis") == "observed_file":
        status, reason = "probable", "Предварительное совпадение по метаданным файла. Нужен дополнительный факт о компоненте."
    elif assignment.get("basis") in ASSIGNMENT_BASIS and item.get("range") and item.get("version"):
        status, reason = "confirmed", "Наблюдаемая версия соответствует проверенному условию каталога для этого продукта."
    else:
        status, reason = "insufficient", "Для решения о применимости нужны проверенные версия и условие правила."
    return {"status": status, "reason": reason}


def version_disagreements(report):
    products = defaultdict(dict)
    for item in report.get("software", []):
        version = observed_version(item.get("version"))
        vendor = publisher(item.get("vendor"))
        if not version or not vendor or item.get("kind") not in ("application", "appx", "file"):
            continue
        evidence = [row for row in version_evidence(item)
                    if row.get("source") != "files" or (row.get("reference") and not cached_binary(row["reference"]))]
        key = (product_key(item["name"]), vendor)
        for row in evidence:
            products[key].setdefault((version, row["source"]), row)
    return [
        {"product": product, "vendor": vendor, "observations": list(versions.values())}
        for (product, vendor), versions in sorted(products.items())
        if len({version for version, _ in versions}) > 1 and len({source for _, source in versions}) > 1
    ]


def cve_text(rows):
    available = [row for row in rows if isinstance(row, dict) and row.get("value")]
    preferred = next((row for row in available if row.get("lang", "").lower().startswith("ru")), None)
    preferred = preferred or next((row for row in available if row.get("lang", "").lower().startswith("en")), None)
    return str((preferred or (available[0] if available else {})).get("value", ""))


def advisory_links(cna):
    links = []
    for item in cna.get("references", []):
        url = item.get("url", "")
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
            continue
        vendor_source = parsed.hostname == "msrc.microsoft.com" or (
            parsed.hostname == "support.broadcom.com" and "/SecurityAdvisories/" in parsed.path)
        if "vendor-advisory" in item.get("tags", []) or vendor_source:
            if url not in links:
                links.append(url)
    return links


def remediation(item):
    if item.get("solution"):
        return item["solution"]
    bound = item["range"]
    action = ("Установите исправление Windows из бюллетеня этой CVE, завершите перезагрузку и проверьте рабочую сборку."
              if item["product"] == WINDOWS_PRODUCT else
              "Установите исправление поставщика для этой CVE и повторите проверку версии приложения.")
    if not bound.get("variants") and not bound["inclusive"] and not bound.get("exact"):
        action += f' Граница затронутого диапазона {bound["until"]} исключена. Сверьте целевую версию с бюллетенем.'
    else:
        action += " Целевую исправленную версию сверяйте по бюллетеню поставщика."
    return action


def coverage_and_processes(report, matches, available):
    by_target = defaultdict(list)
    for item in matches:
        if item.get("scope") == "application":
            by_target[product_key(item["product"]), item["vendor"], product_version(item["version"])].append(item)
    targets = application_targets(report)
    applications = []
    for name, versions_by_vendor in sorted(targets.items()):
        for (vendor, version), item in versions_by_vendor.items():
            rows = by_target[name, vendor, version]
            identifiers = sorted({row["id"] for row in rows})
            applications.append({"name": item["name"], "vendor": item["vendor"], "version": item["version"],
                                 "ids": identifiers, "status": "matched" if identifiers else
                                 "no_match" if (name, vendor) in available else "no_catalog",
                                 "bdu_ids": sorted({code for row in rows for code in row.get("bdu_ids", [])})})
    for (name, vendor, version), rows in by_target.items():
        if rows and (vendor, version) not in targets[name]:
            first = rows[0]
            applications.append({"name": first["product"], "vendor": vendor, "version": first["version"],
                                 "ids": sorted({row["id"] for row in rows}), "status": "matched",
                                 "bdu_ids": sorted({code for row in rows for code in row.get("bdu_ids", [])})})
    for item in report.get("software", []):
        if item.get("kind", "application") == "application" and (
                not publisher(item.get("vendor")) or not observed_version(item.get("version"))):
            applications.append({"name": item["name"], "vendor": item.get("vendor", ""),
                                 "version": item.get("version", ""), "ids": [], "status": "unverified"})
    software_by_path = {}
    for item in report.get("software", []):
        if item.get("kind") == "file":
            for evidence in item.get("evidence", []):
                if evidence.get("reference"):
                    software_by_path[normcase(normpath(evidence["reference"]))] = item
    processes = []
    for row in section_value(report["audit"]["sections"], "processes").get("entries", []):
        path = row.get("path")
        item = software_by_path.get(normcase(normpath(path)), {}) if path else {}
        name = product_key(row.get("product") or item.get("name"))
        vendor = publisher(row.get("vendor") or item.get("vendor"))
        version = observed_version(row.get("version")) or observed_version(item.get("version"))
        architecture = next((evidence_architecture(entry) for entry in item.get("evidence", [])
                             if normcase(normpath(entry.get("reference", ""))) == normcase(normpath(path or ""))), None)
        subject = {"name": row.get("product") or item.get("name", ""), "vendor": row.get("vendor") or item.get("vendor", ""),
                   "evidence": [{"source": "files", "reference": path}]} if path else None
        ids = sorted({finding["id"] for finding in by_target[name, vendor, version]
                      if (not finding.get("range", {}).get("architectures")
                          or architecture in finding["range"]["architectures"])
                      and (subject is None or component_evidence(subject, [finding["id"]]) is not None)})
        filename = normcase(normpath(path)).rsplit("\\", 1)[-1] if path else ""
        component_ids = [identifier for identifier in ids if VERIFIED_PROCESS_COMPONENTS.get(identifier) == filename]
        status = ("matched" if ids else "no_match" if (name, vendor) in available and (vendor, version) in targets[name]
                  else "system" if vendor == "microsoft" and ("operating system" in name or "операционная система" in name)
                  else "unverified")
        processes.append({**row, "cve_ids": ids, "component_cve_ids": component_ids, "catalog_status": status,
                          **({"architecture": architecture} if architecture else {})})
    return applications, processes


def evaluate_catalog(report, rows, *, review=None):
    platform = windows_platform.from_report(report)
    installed = platform.installed if platform else None
    current = ".".join(map(str, installed)) if installed else None
    applications = application_targets(report)
    appx_paths = {item["reference"].casefold() for row in report.get("software", []) if row.get("kind") == "appx"
                  for item in row.get("evidence", []) if item.get("reference") and item.get("registrations", 0) > 0}
    system = section_value(report["audit"]["sections"], "system_files")
    dotnet = [(version, file) for file in system.get("files", []) if file.get("name", "").casefold() == "system.data.dll"
              and (version := versions(str(file.get("version", "")).split(" ", 1)[0]))]
    prepared = []
    groups = {}
    names = platform.names() if installed else ()
    for record in rows:
        identifier = record["external_id"]
        if not bdu.CVE_ID.fullmatch(identifier):
            continue
        cna = next((x["data"] for x in record["containers"] if x["origin"] == "cna"), {})
        mac_product = WINDOWS_PLATFORM_EXCLUSIONS.get(identifier, {}).get("product")
        affected_rows = [affected for affected in cna.get("affected", [])
                         if product_key(affected.get("product")) != mac_product]
        prepared.append((identifier, cna, affected_rows))
        if installed:
            for affected in affected_rows:
                if criteria := windows_version_rows(affected, platform, names):
                    groups[id(affected)] = criteria
    # Выполнять числовые операции пакетами, чтобы амортизировать сериализацию на реальных данных каталога.
    native = native_windows_rules(os.getenv("AUDIT_NATIVE_WINDOWS_RANGES"), installed, groups) if len(groups) >= 128 else None
    results = {}
    for identifier, cna, affected_rows in prepared:
        by_product = defaultdict(list)
        for affected in affected_rows:
            by_product[product_key(affected.get("product")), publisher(affected.get("vendor"))].append(affected)
        scores = [metric[key]["baseScore"] for metric in cna.get("metrics", []) for key in metric
                  if key.startswith("cvssV") and isinstance(metric[key], dict)
                  and type(metric[key].get("baseScore")) in (int, float) and 0 <= metric[key]["baseScore"] <= 10]
        score = max(scores, default=0)
        details = {"id": identifier, "title": cna.get("title", ""), "score": score, "severity": severity(score),
                   "description": cve_text(cna.get("descriptions", [])),
                   "solution": cve_text(cna.get("solutions", [])),
                   "workaround": cve_text(cna.get("workarounds", [])),
                   "advisories": advisory_links(cna)}
        if installed:
            applicable = [(rule, affected) for affected in affected_rows
                          if (key := id(affected)) in groups
                          for rule in (native[key] if native is not None else version_rules(groups[key], installed))]
            choice = windows_rule_choice([rule for rule, _ in applicable])
            selected = next((affected for rule, affected in applicable if rule == choice), {})
            condition = bool(cna.get("configurations") or any(selected.get(field) for field in (
                "modules", "programFiles", "programRoutines")))
            if choice and choice[0] == "affected":
                results[identifier, platform.product, current] = {
                    **details, "scope": "os", "product": platform.product, "vendor": "microsoft",
                    "version": current, "range": choice[2], "evidence": "Сборка и архитектура Windows",
                    "version_evidence": [{"source": "windows_build", "reference": report["architecture"], "version": current}],
                    "assignment": {"basis": "windows_build", "conditional": condition}}
            elif review is not None and applicable:
                excluded = choice is not None and choice[0] == "unaffected" and not condition
                review.append({"id": identifier, "source": "cve", "product": platform.product, "scope": "os", "vendor": "microsoft",
                               "version": current, "status": "not_applicable" if excluded else "insufficient",
                               "reason": ("Запись производителя явно исключает наблюдаемую сборку."
                                          if excluded else "Условия в записи производителя противоречивы или неполны."),
                               "criteria": [rule[2] for rule, _ in applicable], "advisories": details["advisories"]})
        for affected in affected_rows:
            product, vendor = product_key(affected.get("product")), publisher(affected.get("vendor"))
            if (identifier == "CVE-2022-41064" and installed and platform.product == WINDOWS_PRODUCT
                    and platform.architecture == "x64" and vendor == "microsoft"
                    and product == DOTNET_PRODUCT.lower() and dotnet and any(
                        "windows 10" in name.casefold() and "22h2" in name.casefold()
                        for name in affected.get("platforms", []))):
                for found, file in dotnet:
                    path = file.get("path") or file["name"]
                    folders = normcase(normpath(path)).split("\\")
                    architecture = "x64" if "framework64" in folders else "x86" if "framework" in folders else None
                    if rule := application_range(affected, found, architectures=(architecture,) if architecture else ()):
                        version = ".".join(map(str, found))
                        results[identifier, DOTNET_PRODUCT, version] = {
                            **details, "scope": "application", "product": DOTNET_PRODUCT, "vendor": vendor,
                            "version": version, "range": rule, "evidence": "System.Data.dll на Windows 10 22H2",
                            "version_evidence": [{"source": "files", "reference": path, "version": file["version"],
                                                  **({"architecture": architecture} if architecture else {})}],
                            "assignment": {"basis": "system_file", "conditional": bool(cna.get("configurations"))}}
            for (candidate_vendor, candidate_version), item in applications.get(product, {}).items():
                if candidate_vendor != vendor:
                    continue
                if product in ("7-zip", "sqlite"):
                    item = component_evidence(item, [identifier])
                    if item is None:
                        continue
                key = identifier, product, candidate_version
                previous = results.get(key)
                if previous and "architectures" not in previous["range"]:
                    continue
                bounds = application_bounds(affected, candidate_version, application_architectures(item),
                                            by_product[product, vendor])
                if not bounds:
                    continue
                rule = bounds[0]
                if "architectures" in rule:
                    if previous:
                        prior = previous["range"]
                        bounds = list(prior.get("variants", [prior])) + [bound for bound in bounds
                                                                       if bound not in prior.get("variants", [prior])]
                    eligible = sorted({arch for bound in bounds for arch in bound["architectures"]})
                    rule = {**bounds[0], "architectures": eligible}
                    if len(bounds) > 1:
                        rule["variants"] = bounds
                    item = {**item, "evidence": [entry for entry in item.get("evidence", [])
                                                 if evidence_architecture(entry) in eligible]}
                results[key] = {
                    **details, "scope": "application", "product": item["name"], "vendor": vendor,
                    "version": item["version"], "range": rule,
                    "evidence": ", ".join(sorted({entry["source"] for entry in item.get("evidence", [])})),
                    "version_evidence": version_evidence(item),
                    "assignment": application_assignment(item, appx_paths, affected, cna)}
    return sorted(({**row, "remediation": remediation(row), "applicability": finding_applicability(row)}
                   for row in results.values()),
                  key=lambda row: (-row["score"], row["product"], row["id"]))



def aliases(db, source, ids):
    if not ids or "bdu" not in source:
        return {}
    found = db.execute("""
        SELECT r.external_id, link.ref #>> '{}' AS ref
        FROM catalog_records r CROSS JOIN LATERAL jsonb_path_query(r.normalized,
            '$.fields[*] ? (@.name == "identifiers").children[*] ? (@.name == "identifier" && @.attributes.type == "CVE").text') link(ref)
        WHERE r.revision_id = %s AND link.ref #>> '{}' = ANY(%s)
    """, (source["bdu"]["id"], list(ids))).fetchall()
    links = {}
    for item in found:
        if item["ref"] in ids:
            links.setdefault(item["ref"], []).append(item["external_id"])
    return {key: sorted(set(value)) for key, value in links.items()}
