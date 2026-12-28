"""Проверяет материалы, собранные на узле Windows с помощью Windows Script Host."""

from . import bdu_assessment, managed_inventory, oval, oval_evaluator, windows_audit, windows_legacy_oval, windows_platform
from .db import connect
from .sources.base import CatalogError, json_document


COLLECTOR = "auditledger-windows-legacy/1"
MAX_EVIDENCE = 6 * 1024 * 1024
SECTION_STATES = {"collected", "partial", "unavailable"}


def import_capture(path, *, assess_applications=False, oval_definitions=None, oval_facts=None):
    with path.open("rb") as source:
        raw = source.read(MAX_EVIDENCE + 1)
    return parse_capture(raw, assess_applications=assess_applications, oval_definitions=oval_definitions,
                         oval_facts=oval_facts)


def parse_capture(raw, *, assess_applications=False, oval_definitions=None, oval_facts=None):
    if not 0 < len(raw) <= MAX_EVIDENCE:
        raise CatalogError("Снимок Windows пуст или превышает допустимый размер.")
    data = json_document(raw)
    if not isinstance(data, dict) or data.get("format") != COLLECTOR or data.get("platform") != "windows":
        raise CatalogError("Ожидается снимок сборщика Windows Script Host.")
    fields = ("release", "build", "architecture", "host", "os", "role")
    if not all(isinstance(data.get(field), str) and data[field] for field in fields):
        raise CatalogError("В снимке отсутствуют параметры идентификации Windows.")
    service_pack = data.get("service_pack")
    if type(service_pack) is not int or not 0 <= service_pack <= 3:
        raise CatalogError("Некорректный номер Windows Service Pack.")
    profile = windows_platform.from_report(data)
    if not profile:
        raise CatalogError("Сборка и редакция Windows не соответствуют профилю сбора.")
    coverage = data.get("coverage")
    sections = ("software", "updates", "services", "local_accounts")
    required_coverage = {"registry32", "updates", "services", "local_accounts"}
    if profile.architecture != "x86":
        required_coverage.add("registry64")
    if not isinstance(coverage, dict) or set(coverage) != required_coverage or any(
            not isinstance(status, str) or (status not in SECTION_STATES
                and (name, status, profile.role) != ("local_accounts", "not_applicable", "domain_controller"))
            for name, status in coverage.items()):
        raise CatalogError("Отсутствуют статусы сбора данных Windows.")
    if any(not isinstance(data.get(section), list) for section in sections):
        raise CatalogError("Некорректные разделы снимка Windows.")
    inventory = {field: managed_inventory.text(data[field]) for field in fields}
    inventory["platform"] = "windows"
    inventory["collector"] = COLLECTOR
    inventory["product"] = profile.product
    inventory["service_pack"] = service_pack
    inventory["revision"] = profile.revision
    inventory["installation_type"] = profile.installation_type
    inventory["coverage"] = coverage = coverage.copy()
    for section in ("services", "local_accounts"):
        if any(not isinstance(row, dict) for row in data[section]):
            raise CatalogError("Некорректная запись в разделе инвентаризации Windows.")
        inventory[section] = data[section]
        if coverage[section] == "collected" and any(not managed_inventory.text(row.get("name")) for row in data[section]):
            coverage[section] = "partial"
    supplied = data.get("software_coverage")
    if not isinstance(supplied, dict):
        supplied = {}
    registry = [coverage[name] for name in ("registry32", "registry64") if name in coverage]
    registry_status = ("complete" if all(value == "collected" for value in registry) else
                       "unavailable" if all(value == "unavailable" for value in registry) else "partial")
    registry_records = sum(isinstance(row, dict) and row.get("source") == "registry" for row in data["software"])
    services = {"status": "complete" if coverage["services"] == "collected" else coverage["services"],
                "records": len(data["services"])}
    sources = {
        "registry": {"status": registry_status, "records": registry_records},
        "msi": supplied.get("msi"),
        "user_registry": supplied.get("user_registry"),
        "services": supplied.get("services", services),
        "files": supplied.get("files"),
    }
    managed_inventory.windows_lists({**data, "software_coverage": sources}, inventory, legacy=True)
    configuration = {}
    raw_config = data.get("configuration")
    if isinstance(raw_config, dict):
        for name, keys in (("smb", ("server_sign", "client_sign")), ("remote_desktop", ("enabled", "nla"))):
            entry = raw_config.get(name)
            if isinstance(entry, dict):
                values = {key: entry[key] for key in keys if type(entry.get(key)) is bool}
                if values:
                    configuration[name] = {"status": "collected", "value": values}
    inventory["configuration_findings"] = windows_audit.findings(configuration)
    files = data.get("system_files", [])
    if not isinstance(files, list):
        raise CatalogError("Некорректный раздел системных файлов Windows.")
    legacy_oval, legacy_matches = windows_legacy_oval.evaluate(inventory, files)
    if legacy_oval:
        inventory["oval"] = legacy_oval
        inventory["oval_findings"] = legacy_matches
    if bool(oval_definitions) != bool(oval_facts):
        raise CatalogError("Укажите вместе определения и системные характеристики OVAL.")
    if oval_definitions and oval_facts:
        with oval_definitions.open("rb") as stream:
            rules = stream.read(oval.MAX_DEFINITIONS_FILE + 1)
        with oval_facts.open("rb") as stream:
            facts = stream.read(oval.MAX_RESULTS_FILE + 1)
        _, external = oval_evaluator.evaluate(facts, rules, platform="windows")
        oval.validate_node(external, "windows", expected_hostname=inventory["host"])
        inventory["external_oval"] = {
            **external, "findings": [row for row in external["results"]
                                      if oval.is_vulnerability(row) and row["result"] == "true"],
        }
    inventory["assessment"] = {"os": "not_evaluated", "applications": "not_run"}
    if assess_applications:
        with connect() as db:
            revisions = windows_audit.catalog_revisions(db)
            if not revisions:
                raise CatalogError("Для оценки приложений нужна опубликованная редакция БДУ или CVE.")
            inventory["audit"] = {"sections": configuration}
            cards = bdu_assessment.cards(db, revisions, bdu_assessment.selected_names(inventory))
            assessed = bdu_assessment.evaluate(inventory, cards)
            records = windows_audit.published_catalog(db, revisions, windows_audit.catalog_names(inventory))
            matches = windows_audit.evaluate_catalog(inventory, records)
            windows_legacy_oval.merge_findings(matches, legacy_matches)
            bdu_ids = windows_audit.aliases(db, revisions, {match["id"] for match in matches})
        represented = set()
        for finding in matches:
            qualified, rejected = bdu_assessment.qualify(bdu_ids.get(finding["id"], []), finding, assessed)
            finding["bdu_ids"] = [code for code, _ in qualified]
            finding["bdu_basis"] = dict(qualified)
            finding["bdu_rejected"] = rejected
            finding["source"] = "bdu" if qualified else "cve"
            key = (bdu_assessment.product(finding["product"]), bdu_assessment.publisher(finding["vendor"]),
                   windows_audit.product_version(finding["version"]))
            represented.update((code, *key) for code, _ in qualified)
        del inventory["audit"]
        bdu_only = list(bdu_assessment.bdu_only(assessed, represented))
        system_status = windows_audit.system_catalog_status(inventory, revisions)
        inventory["assessment"].update(os=system_status, os_note=windows_audit.SYSTEM_CATALOG_LABELS[system_status],
                                       applications="evaluated", findings=bdu_only + matches, catalog_revisions=revisions)
    return inventory
