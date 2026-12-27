"""Build the standalone, illustrated AuditLedger guide with its complete source listing."""

import argparse
import ast
import base64
import hashlib
import html
import json
import re
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHAPTERS = {
    "administrator": "Установка и работа с сервером",
    "hardening": "Защита и восстановление",
    "developer": "Устройство и сопровождение",
}
FIGURES = {
    "system": ("Архитектура сервера",
               [("Оператор", "HTTPS, роли и проекты"), ("AuditLedger", "Веб-служба и планировщик"),
                ("Хранилище", "Снимки и история PostgreSQL")],
               "Узлы отдают факты через утверждённые транспорты. Rust отдельно оценивает локальные правила."),
    "access": ("Проверки доступа",
               [("Вход", "Соль и scrypt, предел попыток"), ("Сессия", "HTTPS-cookie, срок и отзыв"),
                ("Права", "Роль и область проекта")],
               "Чтение снимка и экспорт проверяют полномочия пользователя на сервере."),
    "storage": ("Защита снимка при хранении",
                [("Сборщик", "Факты и источник версии"), ("Сервер", "AES-256-GCM и отдельный ключ"),
                 ("PostgreSQL", "Шифротекст и метаданные")],
                "Том, резервные копии и экспорт требуют собственной защиты."),
    "task": ("Карточка задания · пример",
             [("Область", "192.0.2.10–192.0.2.20"), ("Режим", "Инвентаризация, 1 источник"),
              ("Окно", "Asia/Irkutsk, 22:00–06:00")],
             "Иллюстрация на адресах для документации. Параметры фиксируются в очереди."),
    "matching": ("Доказательство применимости",
                 [("Идентичность", "Продукт, издатель и версия"), ("Условия", "Диапазон, платформа, компонент"),
                  ("Карточка", "БДУ, CVE и основание")],
                 "Если часть условия не доказана, в отчёте отражается неопределённость."),
    "pipeline": ("Прохождение проектного задания",
                 [("Постановка", "Профиль и окно обслуживания"), ("Обработка", "Сбор или импорт, оценка"),
                  ("Фиксация", "Отчёт, факты и редакции")],
                 "Сохранённый снимок можно переоценить отдельно от повторного сбора."),
    "mfa": ("Активация и обычный вход",
            [("Оператор", "Выдаёт секрет для подключения"), ("Пользователь", "Подтверждает первый код"),
             ("Вход", "Пароль и следующий TOTP")],
            "Секрет и резервные коды остаются вне веб-формы и журнала."),
    "backup": ("Путь резервной копии",
               [("PostgreSQL", "Поток pg_dump"), ("Шифрование", "Открытый ключ получателя age"),
                ("Копия", "Проверка и восстановление в отдельной БД")],
               "Перед восстановлением сервер проверяет шифротекст целиком."),
}

MODULES = {
    "__main__": "Точка входа CLI. Регистрирует полезные команды и передаёт аргументы подсистемам.",
    "_read_export": "Читает подготовленные выгрузки для их обработки сервером.",
    "app": "Публичные HTML- и API-маршруты, ограничения запроса, формы и запуск операций.",
    "auth": "Хеширование паролей, начальный локальный вход, сессии, CSRF и полномочия проекта.",
    "applicability": "Сопоставление наблюдений с условиями применимости и фиксация неопределённости.",
    "bdu_assessment": "Прямая оценка карточек БДУ и проверка связи с совпадением CVE.",
    "catalog": "Хранение оригиналов и метаданных, транзакционная публикация версий источников.",
    "catalog_browser": "Фильтрация карточек и чтение каталога через интерфейс и API.",
    "collect": "Формирует локальные факты конфигурации в контракте снимка.",
    "consolidation": "Подписанный обмен результатами, проверка доверия и повторного импорта.",
    "coverage": "Сопоставляет достаточность собранных данных с требованиями оценки.",
    "cve_baseline": "Загрузка и проверка полного архива CVE перед публикацией.",
    "db": "Подключение к PostgreSQL, миграции с контрольными суммами и ограниченная роль приложения.",
    "device_roles": "Вывод типа устройства из доступных сетевых признаков.",
    "export_signature": "Формат и проверка отдельной подписи Ed25519 для подготовленных выгрузок.",
    "fleet_publish": "Подготовка подписанных материалов для импорта узлов.",
    "http_settings": "Проверяет конфигурацию HTTP, TLS, разрешённые имена и локальный адрес API исполнителя.",
    "managed_audit_report": "Сводка, доказательства, порядок строк и экспорт полного отчёта узла.",
    "managed_collectors": "Чтение инвентаризации через штатные WinRM и SSH с проверкой доверия.",
    "managed_inventory": "Серверный цикл от группы и разрешённой области до снимка и связей с каталогом.",
    "managed_linux_oval": "Выбирает Linux-профиль OVAL по дистрибутиву и менеджеру пакетов.",
    "managed_run_report": "Объединяет результаты источников в отчёт запуска.",
    "managed_services": "Читает согласованные метаданные сервисов и сохраняет результаты по узлам.",
    "mfa": "Подключает TOTP, шифрует секреты и расходует одноразовые коды.",
    "model": "Проверяет и нормализует модели и каноническое представление для хеширования.",
    "network": "Принимает сетевые наблюдения в поддерживаемых форматах и извлекает признаки.",
    "network_monitor": "Сравнивает наблюдения с эталоном и историей проекта.",
    "node_sources": "Проверяет источники узлов, диапазоны, подписи и входные выгрузки.",
    "folder_snapshots": "Приводит JSON от WSH и PowerShell к общей модели оценки и сохраняет проверенную подпись.",
    "oval_evaluator": "Организует вычисление поддерживаемых условий OVAL по сохранённым данным.",
    "oval_profiles": "Публикует, проверяет подписи и выбирает конкретную редакцию OVAL-профиля.",
    "protected_files": "Шифрует выгрузки отчётов и передаёт резервные копии PostgreSQL в age.",
    "queue": "Выдача локального задания по аренде и безопасная запись результата исполнителя.",
    "retention": "Предпросмотр и пакетная очистка истории с сохранением используемых данных.",
    "scanoval_archive": "Проверяет архив правил ScanOVAL Astra и готовит локальный пакет.",
    "segmentation": "Сверяет наблюдавшиеся связи с заданной политикой сегментации.",
    "server_jobs": "Планирование, выдача и итог проектных операций с фиксацией параметров запуска.",
    "siem": "Настраиваемый XML-экспорт и стабильные идентификаторы событий.",
    "snapshot_storage": "Шифрование, открытие и проверка целостности управляемых снимков.",
    "software_release": "Подготовка, проверка и выбор подписанной сборки.",
    "task_windows": "Разбирает окна и определяет допустимость времени запуска.",
    "topology": "Нормализует наблюдения, узлы и связи для отображения карты.",
    "training": "Создаёт локальные синтетические факты для учебного режима.",
    "update_mirror": "Управляет подписанным манифестом, публикацией и чтением зеркала.",
    "windows_audit": "Проверки Windows и оценка продуктовых, версионных и компонентных критериев.",
    "windows_host_audit": "PowerShell-сбор параметров работающей ОС, политик и служб.",
    "windows_inventory": "PowerShell-сбор ПО, файлов, версий и архитектуры исполняемых файлов.",
    "windows_local_accounts": "Читает локальные учётные записи, членство и параметры политики.",
    "windows_system_files": "Читает версии, пути и атрибуты контрольных системных файлов.",
}
SYMBOLS = {
    "app:require_same_origin": "Проверка происхождения браузерного запроса до изменения состояния.",
    "windows_audit:application_targets": "Подбирает доказательства, пригодные для оценки идентичности продукта.",
    "windows_audit:catalog_file_evidence": "Отклоняет кэш и файлы, которых недостаточно для идентификации продукта.",
    "windows_audit:component_evidence": "Проверяет, относится ли карточка к наблюдаемому исполняемому компоненту.",
    "windows_audit:application_range": "Сравнивает установленную версию с подходящим критерием и платформой.",
    "windows_audit:evaluate_catalog": "Формирует версии, доказательства и основания применимости CVE.",
    "bdu_assessment:qualify": "Проверяет допустимость привязки идентификатора БДУ к совпадению CVE.",
    "managed_inventory:store_batch": "Сохраняет оценённую пачку снимков и сведения о применённых источниках.",
    "managed_inventory:reassessment_result": "Применяет текущие редакции к уже сохранённым фактам.",
    "folder_snapshots:parse": "Проверяет формат, идентификацию и покрытие перед серверной оценкой.",
    "folder_snapshots:store": "Привязывает проверенную подпись к снимку и запускает тот же расчёт, что и штатный аудит.",
    "app:assess_snapshot_folder": "Разрешает запуск администратору проекта с проверкой CSRF и принадлежности папки.",
    "managed_audit_report:inventory_assessment": "Привязывает строки к допустимым карточкам по их доказательствам.",
    "managed_audit_report:audit_tables": "Упорядочивает строки и сохраняет отдельные доказательства по каждому файлу.",
    "snapshot_storage:open_snapshot": "Проверяет целостность и раскрывает полезные данные по серверному ключу.",
}

TEXT_SUFFIXES = {".py", ".rs", ".cs", ".sql", ".ps1", ".psm1", ".psd1", ".html", ".js", ".mjs", ".cjs",
                 ".css", ".json", ".xml", ".toml", ".yaml", ".yml", ".txt", ".svg", ".md", ".nsi", ".nsh",
                 ".sh", ".cmd", ".bat", ".lock", ".vbs", ".wxs"}
SOURCE_ROOTS = ("auditledger", "worker", "star-engine", "migrations", "contracts", "checks", "tests", "installer",
                "server", "windows-agent", "linux-agent", "scripts", "qa")
ROOT_FILES = (".dockerignore", ".env.example", ".gitattributes", ".gitignore", "Cargo.lock", "Cargo.toml", "Dockerfile",
              "compose.yaml", "LICENSE", "README.md", "pyproject.toml", "rust-toolchain.toml", "uv.lock")
SECRET = re.compile(rb"-----BEGIN (?:RSA |OPENSSH |EC |ENCRYPTED )?PRIVATE KEY-----\r?\n|"
                    rb"\b(?:ghp_[a-zA-Z0-9]{36}|AKIA[A-Z0-9]{16}|sk-proj-[A-Za-z0-9_-]{20,})\b")
EXCLUDED_SOURCE_DIRS = frozenset({
    ".git", ".venv", ".cargo", ".cargo-home", ".tooling", ".playwright-cli", ".pytest_cache",
    ".release-upload", ".local",
    "__pycache__", "node_modules", "pydeps", "vendor", "evidence", "test-evidence", "secrets",
    "private-vm-credentials", "output", "manual", "build", "dist", "blob", "blobs",
    "large-evidence", "synthetic-evidence",
})
EXCLUDED_SOURCE_SUFFIXES = frozenset({
    ".pyc", ".key", ".pem", ".p12", ".pfx", ".age", ".pcap", ".pcapng", ".log", ".zip", ".exe",
    ".dump", ".env", ".blob", ".bin", ".dat", ".dll", ".so", ".dylib", ".a", ".lib", ".o", ".obj",
    ".iso", ".img", ".tar", ".gz", ".7z", ".rar", ".pdf", ".docx", ".pptx", ".xlsx",
    # Local SQLite files and transaction journals can contain private working data.
    *(ext + sidecar for ext in (".db", ".sqlite", ".sqlite3")
      for sidecar in ("", "-wal", "-shm", "-journal")),
})
SENSITIVE_SOURCE_NAMES = frozenset({
    "owner.json", "agent.json", "enrollment.json", "enrollment-profile.json",
    "credentials.json", "cookies.json", "cookie.json", "csrf-token.json",
})


def source_selected(path):
    """Выбирает собственные исходники без сборок, учётных данных и сохранённых evidence."""
    parts = path.parts
    if not parts or any(part in EXCLUDED_SOURCE_DIRS or part == "target" or part.startswith("target-")
                        or part.startswith(".verify-") or part.startswith(".rpc-ownership-") for part in parts):
        return False
    if path.suffix.lower() in EXCLUDED_SOURCE_SUFFIXES or path.name.lower() in {".env", ".upload-state.json"}:
        return False
    if path.name.lower() in SENSITIVE_SOURCE_NAMES:
        return False
    return True




def diagram(key):
    title, panels, note = FIGURES[key]
    steps = "".join(f"<li><strong>{html.escape(heading)}</strong><span>{html.escape(body)}</span></li>"
                    for heading, body in panels)
    return (f'<figure class="diagram"><figcaption>{html.escape(title)}</figcaption>'
            f'<ol>{steps}</ol><p>{html.escape(note)}</p></figure>')


def inline_markup(value, links):
    parts = re.split(r"(\*\*[^*]+\*\*|\x60[^\x60]+\x60|\[[^]]+\]\([^)]+\))", value)
    for index, part in enumerate(parts):
        if part.startswith("**") and part.endswith("**"):
            parts[index] = f"<strong>{html.escape(part[2:-2])}</strong>"
        elif part.startswith("\x60") and part.endswith("\x60"):
            parts[index] = f"<code>{html.escape(part[1:-1])}</code>"
        elif match := re.fullmatch(r"\[([^]]+)\]\(([^)]+)\)", part):
            label, url = match.groups()
            # In Markdown, links point to real chapter headings. The combined
            # offline guide has stable numeric IDs and embeds the linked files.
            section = re.fullmatch(r"hardening\.md#([1-9][0-9]*)-[\w-]+", url)
            if section:
                url = f"#hardening-{section[1]}"
            elif url == "../../LICENSE":
                url = "#license"
            elif url == "index.md#исходники-руководства":
                url = "#listings"
            elif url.startswith(("../", "edition/", "index.md#")):
                path = (HERE / url.split("#", 1)[0]).resolve().relative_to(ROOT).as_posix()
                url = links[path]
            if not url.startswith(("#", "https://")):
                raise ValueError(f"Unsupported guide link: {url}")
            parts[index] = f'<a href="{html.escape(url, quote=True)}">{html.escape(label)}</a>'
        else:
            parts[index] = html.escape(part)
    return "".join(parts)


def render_chapter(lines, links):
    blocks = []
    list_tag = None
    code = None
    for line in lines:
        if code is not None:
            if line == "~~~":
                blocks.append(f'<pre tabindex="0"><code>{html.escape(chr(10).join(code))}</code></pre>')
                code = None
            else:
                code.append(line)
            continue

        match = re.fullmatch(r"(-|\d+\.) (.+)", line)
        next_list = ("ul" if match[1] == "-" else "ol") if match else None
        if next_list != list_tag:
            if list_tag:
                blocks.append(f"</{list_tag}>")
            if next_list:
                blocks.append(f"<{next_list}>")
            list_tag = next_list

        if match:
            blocks.append(f"<li>{inline_markup(match[2], links)}</li>")
        elif line.startswith("~~~"):
            code = []
        elif figure := re.fullmatch(r"\[\[figure:(\w+)\]\]", line):
            blocks.append(diagram(figure[1]))
        elif line == "[[illustration:report]]":
            graphic = (HERE / "report-example.svg").read_text(encoding="utf-8")
            blocks.append(f'<figure class="illustration">{graphic}<figcaption>Учебная схема. Адреса и статусы приведены для примера.</figcaption></figure>')
        elif line.startswith("### "):
            blocks.append(f"<h4>{inline_markup(line[4:], links)}</h4>")
        elif line:
            blocks.append(f"<p>{inline_markup(line, links)}</p>")
    if code is not None:
        raise ValueError("Unclosed code block in guide")
    if list_tag:
        blocks.append(f"</{list_tag}>")
    return "\n".join(blocks)


def build_chapters(links):
    sections = []
    navigation = []
    for name, title in CHAPTERS.items():
        markdown = (HERE / f"{name}.md").read_text(encoding="utf-8")
        chapters = re.split(r"^## (\d+)\. (.+)\n", markdown, flags=re.MULTILINE)
        menu = [f'<li><a href="#{name}">К началу раздела</a></li>']
        content = [f'<section class="sheet" id="{name}"><h2>{html.escape(title)}</h2>']
        for number, heading, body in zip(chapters[1::3], chapters[2::3], chapters[3::3], strict=True):
            key = f"{name}-{number}"
            heading = html.escape(heading)
            menu.append(f'<li><a href="#{key}">{heading}</a></li>')
            opened = " open" if name == "administrator" and number == "2" else ""
            content.append(f'<details class="chapter" id="{key}"{opened}><summary><h3>{heading}</h3></summary>'
                           f'<div class="chapter-body">{render_chapter(body.splitlines(), links)}</div></details>')
        sections.append("\n".join(content) + "</section>")
        navigation.append(f'<details><summary>{html.escape(title)}</summary><ul>{"".join(menu)}</ul></details>')
    return "\n".join(navigation), "\n".join(sections)


def file_description(path):
    name = path.stem
    if path.name == "LICENSE":
        return "Текст лицензии MIT для собственных исходников и руководства AuditLedger."
    if path.parts[0] == "tests":
        return "Автоматические проверки поведения. В тестах используются зафиксированные входы и ожидаемые результаты."
    if path.parts[0] == "installer":
        return "Комплект установки Windows. Мастер собирает пакет, а сценарии подготавливают PostgreSQL, каталоги и фоновые процессы."
    if path.parts[:2] == ("auditledger", "sources"):
        return f"Слой источников каталога. Модуль {name} обрабатывает свой формат или общую проверку входа."
    if path.parts[0] == "migrations":
        return f"Миграция {name.split('_', 1)[0]}. Применяется в последовательности с контролем SHA-256."
    if path.parts[0] == "contracts":
        return "Контракт данных или интерфейса. Схемы CVE сопровождаются собственным уведомлением CC0."
    if path.parts[0] == "checks":
        return "Декларативные условия оценки для собранных фактов конфигурации."
    if path.parts[0] == "worker":
        return "Rust-исполнитель локальных проверок. Код расчёта и клиент очереди находятся в src."
    if path.parts[0] == "server":
        return "Native Rust-сервер: API, планировщик, project workers, хранение и оценка сохранённых фактов."
    if path.parts[0] == "windows-agent":
        return "Native Windows-агент: служба, сбор инвентаризации, продолжение файлового обхода и защищённая передача."
    if path.parts[0] == "linux-agent":
        return "Native Linux-агент: systemd-служба, shell-сбор инвентаризации и защищённая передача снимков."
    if path.parts[0] == "scripts":
        return "Сценарий сборки, развёртывания или авторизованной приёмки; не является сырым протоколом испытания."
    if path.parts[0] == "qa":
        return "Локальный QA-сценарий проекта. Сборочные каталоги и сохранённые evidence в листинг не входят."
    if path.parts[0] == "star-engine":
        return "Исходники и параметры сборки визуальной сцены входа."
    if path.parts[:2] == ("auditledger", "templates"):
        return f"Шаблон представления {name}. Данные вычисляются сервером и передаются в контекст."
    if path.parts[:2] == ("auditledger", "static"):
        return f"Ресурс браузерного интерфейса {path.name}."
    if path.parts[0] == "auditledger":
        return MODULES.get(name, f"Модуль {name}. Точки входа перечислены ниже с номерами строк.")
    if path.parts[0] == "docs":
        return "Исходный материал руководства или справочный документ проекта."
    return f"Файл {path.name} задаёт окружение, сборку или закреплённые версии зависимостей."


def list_symbols(path, source):
    if path.suffix == ".py":
        tree = ast.parse(source, filename=path.as_posix())
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                documented = SYMBOLS.get(f"{path.stem}:{node.name}") or ast.get_docstring(node)
                if not documented and getattr(node, "decorator_list", []):
                    routes = [ast.unparse(decorator) for decorator in node.decorator_list
                              if ast.unparse(decorator).startswith("app.")]
                    if routes:
                        documented = "Маршрут " + ", ".join(routes)
                yield node.lineno, node.name, documented.splitlines()[0] if documented else ""
    else:
        patterns = {
            ".rs": r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|enum|struct|trait)\s+(\w+)",
            ".ps1": r"^\s*function\s+([\w-]+)",
            ".sql": r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:UNIQUE\s+)?(?:TABLE|INDEX|FUNCTION|VIEW)\s+([\w.]+)",
            ".js": r"^\s*(?:export\s+)?(?:async\s+)?(?:function|class)\s+(\w+)",
            ".html": r"\{%-?\s*(?:macro|block)\s+([\w-]+)",
        }
        if pattern := patterns.get(path.suffix):
            for line_no, line in enumerate(source.splitlines(), 1):
                if match := re.search(pattern, line, re.IGNORECASE):
                    yield line_no, match[1], ""


def source_paths():
    yield from (ROOT / path for path in ROOT_FILES)
    yield from (HERE / f"{name}.md" for name in CHAPTERS)
    yield from (HERE / name for name in ("build.py", "guide.html", "index.md", "report-example.svg"))
    for name in ("architecture.md", "deployment.md", "operations.md", "testing.md", "third-party.md"):
        yield ROOT / "docs" / name
    for group in SOURCE_ROOTS:
        for path in (ROOT / group).rglob("*"):
            relative = path.relative_to(ROOT)
            if path.is_file() and not path.is_symlink() and source_selected(relative):
                yield path



def download_url(data, media_type):
    return f"data:{media_type};base64,{base64.b64encode(data).decode('ascii')}"


def build_listing():
    manifest = []
    sections = []
    links = {}
    for number, file in enumerate(sorted(source_paths()), 1):
        path = file.relative_to(ROOT)
        name = path.as_posix()
        raw = file.read_bytes()
        key = f"source-{number}"
        item = {"path": name, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        if file.suffix not in TEXT_SUFFIXES and path.name not in ROOT_FILES:
            manifest.append(item | {"type": "resource"})
            continue
        if SECRET.search(raw) and file != HERE / "build.py":
            raise ValueError(f"Sensitive material marker in {name}. Verify the file before exporting.")
        source = raw.decode("utf-8-sig")
        lines = source.splitlines()
        manifest.append(item | {"lines": len(lines), "type": "text"})
        links[name] = f"#{key}"
        name = html.escape(name, quote=True)
        sections.append(f'<details class="source" id="{key}" data-path="{name}">'
                        f'<summary>{name} <small>· {len(lines)} строк</small></summary>'
                        f'<template><div class="source-body"><p>{html.escape(file_description(path))}</p>')
        symbols = list(list_symbols(path, source))
        if symbols:
            sections.append('<ul class="symbols">')
            for line_no, ident, detail in symbols:
                suffix = f" · {html.escape(detail)}" if detail else ""
                sections.append(f'<li><a href="#{key}-{line_no}">{line_no} · {html.escape(ident)}</a>{suffix}</li>')
            sections.append("</ul>")
        sections.append('<pre tabindex="0" aria-label="Исходный код"><code>')
        for line_no, line in enumerate(lines, 1):
            sections.append(f'<span class="line" id="{key}-{line_no}"><a class="number" href="#{key}-{line_no}">'
                            f'{line_no}</a>{html.escape(line)}</span>')
        sections.append('</code></pre></div></template></details>')
    resources = [item for item in manifest if item["type"] == "resource"]
    resource_list = "".join(f"<li>{html.escape(item['path'])} · {item['bytes']} байт</li>" for item in resources)
    total = sum(item.get("lines", 0) for item in manifest)
    manifest_url = download_url(json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"), "application/json")
    content = (f'<p>{len(links)} текстовых файлов · {total:,} строк · {len(resources)} двоичных ресурсов. '
               f'<a href="{manifest_url}" download="source-manifest.json">Скачать реестр SHA-256</a>.</p>'
               '<label for="source-filter">Поиск по пути к файлу</label>'
               '<input id="source-filter" type="search" autocomplete="off" placeholder="Например, mfa.py">'
               f'<p class="muted" id="source-count" role="status">Файлов показано: {len(links)}</p>'
               '<noscript><p>Чтобы раскрывать исходники и пользоваться поиском, включите JavaScript в браузере.</p></noscript>'
               + "\n".join(sections) + f'<h4>Двоичные ресурсы в реестре</h4><ul>{resource_list}</ul>')
    return content, links, total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "handbook")
    output = parser.parse_args().output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    listing, links, total = build_listing()
    navigation, chapters = build_chapters(links)
    license_bytes = (ROOT / "LICENSE").read_bytes()
    sections = {
        "VERSION": tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"],
        "NAV": navigation,
        "ALGORITHM": diagram("pipeline"),
        "CHAPTERS": chapters,
        "LISTING": listing,
        "NOTICES": links["docs/third-party.md"],
        "LICENSE": html.escape(license_bytes.decode("utf-8")),
        "LICENSE_DATA": download_url(license_bytes, "text/plain;charset=utf-8"),
    }
    template = (HERE / "guide.html").read_text(encoding="utf-8")
    guide = re.sub(r"@@([A-Z_]+)@@", lambda match: sections[match[1]], template)
    output.joinpath("AuditLedger-Guide.html").write_text(guide, encoding="utf-8")
    print(f"AuditLedger-Guide.html: {len(links)} text files, {total} source lines")


if __name__ == "__main__":
    main()
