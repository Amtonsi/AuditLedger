"""Декларативные параметры экспорта отчётов в PDF и HTML в рамках проекта."""

from .sources.base import CatalogError


SEVERITIES = {"critical": "Критический", "high": "Высокий", "medium": "Средний", "low": "Низкий",
              "info": "Информация", "unknown": "Без уровня"}
SEVERITY_KEYS = {name.casefold(): key for key, label in SEVERITIES.items() for name in (key, label)}
SECTIONS = {"nodes": "Результаты по узлам", "findings": "Подробные находки", "services": "Метаданные сервисов",
            "catalogs": "Редакции источников"}


def configuration(name, severities, sections):
    name = name.strip()
    if not 1 <= len(name) <= 120:
        raise CatalogError("Введите название шаблона длиной до 120 символов.")
    if set(severities) - SEVERITIES.keys() or not sections or set(sections) - SECTIONS.keys():
        raise CatalogError("Проверьте фильтр опасности и выберите хотя бы один раздел отчёта.")
    return {"name": name, "severities": [key for key in SEVERITIES if key in severities],
            "sections": [key for key in SECTIONS if key in sections]}


def severity_level(finding):
    # OVAL сохраняет метку серьёзности каталога, а сопоставление версий сохраняет ключ.
    value = finding.get("severity")
    return SEVERITY_KEYS.get(value.strip().casefold(), "unknown") if isinstance(value, str) else "unknown"


def selected_level(finding, template):
    levels = template.get("severities", ()) if template else ()
    return not levels or severity_level(finding) in levels


def template_note(template):
    if template is None:
        return ""
    levels = ", ".join(SEVERITIES[key] for key in template["severities"]) or "все уровни"
    return f"Шаблон «{template['name']}» · {levels}"


def listing(db, project_id):
    return db.execute("""
        SELECT id, name, severities, sections FROM project_report_templates
        WHERE project_id = %s ORDER BY lower(name), id
    """, (project_id,)).fetchall()


def find(db, project_id, template_id):
    return db.execute("""
        SELECT id::text AS id, name, severities, sections FROM project_report_templates WHERE project_id = %s AND id = %s
    """, (project_id, template_id)).fetchone()
