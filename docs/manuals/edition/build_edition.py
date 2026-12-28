"""Собирает автономное издание AuditLedger и точный снимок исходников."""

import argparse
import base64
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

EDITION = Path(__file__).resolve().parent
ROOT = EDITION.parents[2]
QA_DIR_EXPLICIT = "AUDITLEDGER_QA_DIR" in os.environ
QA_EVIDENCE = Path(os.environ.get("AUDITLEDGER_QA_DIR", ROOT.parent / "qa")) / "evidence"
sys.path.insert(0, str(EDITION.parent))
from build import ROOT_FILES, TEXT_SUFFIXES, file_description, list_symbols, source_selected


CHAPTERS = [
    ("01-introduction.md", "Назначение и архитектура"),
    ("02-authorized-use.md", "Условия применения"),
    ("03-installation.md", "Установка и первый вход"),
    ("04-operations.md", "Работа с AuditLedger"),
    ("05-testing.md", "Подтверждённые испытания"),
    (None, "Исходный код и контрольные суммы"),
]
INCLUDES = {
    "operations": ROOT / "docs/operations.md",
    "legal": ROOT / "docs/legal-use.md",
    "security": EDITION / "04-security.md",
    "snapshots": EDITION / "04-snapshots.md",
    "changes": EDITION / "05-changes.md",
    "testing": ROOT / "docs/testing.md",
}
SECRET = re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{36,}|"
                    rb"AKIA[A-Z0-9]{16}|AGE-SECRET-KEY-[A-Z0-9]{30,}|sk-proj-[A-Za-z0-9_-]{30,})\b")
PRIVATE_KEY_BLOCK = re.compile(
    rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\r?\n(.*?)"
    rb"-----END (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
    re.DOTALL,
)
QUOTED_SECRET = re.compile(
    rb"(?<!, )\b(?:password|enrollment_token|csrf_token|csrftoken)\b[\"']?\s*[:=]\s*"
    rb"[\"'][A-Za-z0-9._~+/=-]{16,}[\"']",
    re.IGNORECASE,
)
LIVE_COOKIE = re.compile(
    rb"(?:set-cookie:\s*)?(?:session|auditledger_session)=[A-Za-z0-9._~+/=-]{24,}",
    re.IGNORECASE,
)
CLOUD_PATH = b"/One" b"Drive/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def contains_private_key(data):
    """Отличает заполненный PEM от безобидного маркера в коде его разбора."""
    for match in PRIVATE_KEY_BLOCK.finditer(data):
        if len(re.sub(rb"[^A-Za-z0-9+/=]", b"", match[1])) >= 32:
            return True
    return False


def safe_source(path, data):
    """Запрещает секреты и пути текущей машины без исключений для отдельных файлов."""
    if (SECRET.search(data) or QUOTED_SECRET.search(data) or LIVE_COOKIE.search(data)
            or contains_private_key(data)):
        raise ValueError(f"Обнаружен возможный секрет в {path}")
    lowered = data.lower()
    home = str(Path.home()).encode().lower()
    home_posix = Path.home().as_posix().encode().lower()
    if CLOUD_PATH.lower() in lowered.replace(b"\\", b"/") or home in lowered or home_posix in lowered:
        raise ValueError(f"Обнаружен личный путь в {path}")
    return data


def json_file(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def data_url(data, media):
    return f"data:{media};base64,{base64.b64encode(data).decode('ascii')}"


CAPTURES = {
    "home": "Рабочая область, проекты и последние обследования",
    "workspace": "Обзор проекта и навигация",
    "tasks": "Задания, расписание и журнал запусков",
    "topology": "Топология и типы узлов",
    "observations": "Источники сетевых наблюдений",
    "analysis": "Ручной анализ и выбор сетевого инструмента",
    "segmentation": "Наблюдаемые связи и правила сегментации",
    "inventory": "Инвентаризация и фильтры сохранённых снимков",
    "snapshot-current": "Текущие снимки узлов. Для office-01 выбран снимок за 12:00",
    "snapshot-history": "История снимков. Отчёт office-01 за 10:00 сохранён последним, в 13:00",
    "answer-transitions-111": "Переходы в выгрузке HTML. В учебном примере один ответ изменился с false на true, два остались прежними",
    "snapshot": "Карточка узла и результаты Windows OVAL по сохранённым данным",
    "program-evidence": "Две записи о программе «Клиент архива» в одном снимке",
    "software-coverage": "Источники сведений о программах и ограничения Windows Installer",
    "audit-coverage": "Полнота сбора по разделам аудита",
    "oval": "Сведения о реестре в двух представлениях Windows",
    "export": "Результаты проверки в автономном HTML-отчёте",
    "endpoint-agents": "Установочный комплект и зарегистрированные агенты сбора",
    "monitor": "Контроль узлов и утверждение эталона проекта",
    "coverage": "Раздел покрытия",
    "reports": "Таблица отчётов узлов",
    "snapshot-folder": "Архив импорта снимков и ссылки на отчёты узлов",
    "applicability": "Результаты применимости",
    "remediation": "Контроль устранения",
    "consolidation": "Консолидация подписанных результатов",
    "siem-templates": "Шаблоны SIEM",
    "catalog": "Поиск по карточкам каталогов",
    "settings": "Настройки сервера и источники обновлений",
    "security": "Безопасность сервера и тайм-аут сеанса",
    "storage": "Сроки хранения данных",
    "users": "Управление пользователями",
    "account": "Пароль, второй фактор и сеансы",
    "loading": "Сборка рабочего пространства после входа",
}

def selected(path):
    """Выбирает любой собственный текстовый исходник, кроме архивной приёмки."""
    parts = path.parts
    if not parts or not source_selected(path):
        return False
    if parts[0] == "docs" and len(parts) > 1 and parts[1] in {"acceptance", "manual"}:
        return False
    return True


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def source_files(commit):
    """Читает рабочее дерево напрямую либо точные байты указанного Git-коммита."""
    if commit:
        names = git("ls-tree", "-r", "--name-only", "-z", commit).decode("utf-8").split("\0")
        for name in names:
            if name and selected(Path(name)):
                yield name, safe_source(name, git("show", f"{commit}:{name}"))
        return
    for directory, dirnames, filenames in os.walk(ROOT):
        current = Path(directory)
        relative_dir = current.relative_to(ROOT)
        dirnames[:] = sorted(
            name for name in dirnames
            if source_selected(relative_dir / name)
        )
        for filename in sorted(filenames):
            file = current / filename
            relative = file.relative_to(ROOT)
            if selected(relative) and file.is_file() and not file.is_symlink():
                name = relative.as_posix()
                yield name, safe_source(name, file.read_bytes())


def source_listing(source, output):
    inventory, sections, links, binaries = [], [], {}, []
    sums = []
    seen = set()
    with ZipFile(output / "source-snapshot.zip", "w", ZIP_DEFLATED, compresslevel=9) as archive:
        for offset, (name, data) in enumerate(source, 1):
            if name in seen:
                raise ValueError(f"Дубликат пути источника: {name}")
            seen.add(name)
            path = Path(name)
            key = f"source-{offset}"
            label = html.escape(name)
            description = file_description(path)
            row = {"path": name, "component": path.parts[0], "type": path.suffix or path.name,
                   "purpose": description, "bytes": len(data), "sha256": sha(data)}
            archive.writestr(name, data)
            sums.append(f"{row['sha256']}  {name}\n")
            if path.suffix in TEXT_SUFFIXES | {".cmd", ".bat", ".lock", ".vbs", ".wxs"} or name in ROOT_FILES:
                row["kind"] = "text"
                original = data.decode("utf-8-sig")
                shown = original.replace("\r\n", "\n").replace("\r", "\n")
                eol = "CRLF" if b"\r\n" in data else "LF"
                row.update(encoding="UTF-8 BOM" if data.startswith(b"\xef\xbb\xbf") else "UTF-8",
                           line_endings=eol, lines=len(shown.splitlines()))
                links[name] = f"#{key}"
                symbols = list(list_symbols(path, original))
                notes = "".join(
                    f'<li><a href="#{key}-{n}">{n} · {html.escape(symbol)}</a>'
                    f' {html.escape(detail)}</li>' for n, symbol, detail in symbols if detail or n
                )
                lines = "".join(f'<span id="{key}-{i}" data-line="{i}">{html.escape(line)}</span>\n'
                                for i, line in enumerate(shown.split("\n"), 1))
                if not shown.endswith("\n"):
                    lines = lines[:-1]
                else:
                    lines = lines[:lines.rfind('<span ')]
                body = (f'<p>{html.escape(description)}</p><p>{row["encoding"]} · {eol} · {row["lines"]} строк</p>'
                        f'<ul class="symbols">{notes}</ul><pre class="listing"><code>{lines}</code></pre>')
                sections.append(f'<details class="source" id="{key}" data-path="{label}"><summary>{label}'
                                f'</summary><div class="source-body"><p>{row["bytes"]} байт · '
                                f'<code class="hash">{row["sha256"]}</code></p>{body}</div></details>')
            else:
                row["kind"] = "binary"
                binaries.append(row)
            inventory.append(row)
    if binaries:
        rows = "".join(
            f'<tr><td><code>{html.escape(item["path"])}</code></td><td>{html.escape(item["purpose"])}</td>'
            f'<td>{item["bytes"]}</td><td><code class="hash">{item["sha256"]}</code></td></tr>'
            for item in binaries
        )
        sections.append('<h3>Двоичные ресурсы (не вставлены как текст)</h3>'
                        '<p>Точные байты находятся только в ZIP-снимке; путь, размер и SHA-256 приведены отдельно.</p>'
                        '<div class="table"><table><thead><tr><th>Путь</th><th>Назначение</th><th>Байт</th>'
                        '<th>SHA-256</th></tr></thead><tbody>' + rows + '</tbody></table></div>')
    json_file(output / "source-index.json", inventory)
    (output / "source-manifest.sha256").write_bytes("".join(sums).encode("utf-8"))
    return inventory, links, sections


class Renderer:
    def __init__(self, links):
        self.links = links
        self.figures = json.loads((EDITION / "figures.json").read_bytes())
        self.figure_count = 0
        self.shown_figures = set()
        self.heading_count = 0
        self.heading_ids = {}

    def inline(self, value, source):
        pattern = r"(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))"
        result = []
        for part in re.split(pattern, value):
            if part.startswith("`") and part.endswith("`"):
                style = ' class="instant"' if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z", part[1:-1]) else ""
                result.append(f"<code{style}>{html.escape(part[1:-1])}</code>")
            elif part.startswith("**") and part.endswith("**"):
                result.append(f"<strong>{html.escape(part[2:-2])}</strong>")
            elif link := re.fullmatch(r"\[([^\]]+)\]\(([^)]+)\)", part):
                label, target = link.groups()
                if target.startswith("https://") or target in {"#contents", "#chapter-6"}:
                    url = target
                else:
                    file = (source.parent / target.split("#")[0]).resolve()
                    name = file.relative_to(ROOT).as_posix() if file.is_relative_to(ROOT) else ""
                    url = self.links.get(name)
                text = html.escape(label)
                result.append(f'<a href="{html.escape(url, quote=True)}">{text}</a>' if url else text)
            else:
                result.append(html.escape(part))
        return "".join(result)

    def figure(self, key):
        if key in self.shown_figures:
            return f'<p><a href="#figure-{key}">См. схему «{html.escape(self.figures[key][0])}»</a></p>'
        self.shown_figures.add(key)
        self.figure_count += 1
        title, steps, legend = self.figures[key]
        nodes = []
        for i, item in enumerate(steps):
            head, bottom = map(html.escape, item.split("|"))
            x = 20 + i * 330
            nodes.append(f'<g><rect x="{x}" y="16" width="290" height="112" fill="#fff" stroke="#111"/>'
                         f'<path d="M{x} 16h8v112h-8z" fill="#F4CE20"/>'
                         f'<text x="{x+22}" y="57" font-size="17" font-weight="700">{head}</text>'
                         f'<text x="{x+22}" y="87" font-size="13">{bottom}</text></g>')
            if i + 1 < len(steps):
                nodes.append(f'<path d="M{x+298} 72h24m-8 -7l8 7 -8 7" fill="none" stroke="#111" stroke-width="2"/>')
        svg = '<svg role="img" viewBox="0 0 1010 146" aria-label="' + html.escape(title) + '">' + "".join(nodes) + "</svg>"
        return (f'<figure id="figure-{key}">{svg}<figcaption>Рисунок {self.figure_count}. {html.escape(title)}. '
                f'{html.escape(legend)}</figcaption></figure>')

    def blocks(self, source):
        lines = source.read_text(encoding="utf-8-sig").splitlines()
        output, i = [], 0
        while i < len(lines):
            line = lines[i].strip()
            i += 1
            if not line or line.startswith("# "):
                continue
            if line.startswith(("```", "~~~")):
                fence, code = line[:3], []
                while i < len(lines) and not lines[i].strip().startswith(fence):
                    code.append(lines[i])
                    i += 1
                if i == len(lines):
                    raise ValueError(f"Unclosed code fence in {source.name}")
                output.append('<pre class="command"><code>' + html.escape("\n".join(code)) + '</code></pre>')
                i += 1
            elif line.startswith("|"):
                rows = [line]
                while i < len(lines) and lines[i].lstrip().startswith("|"):
                    rows.append(lines[i].strip())
                    i += 1
                cells = [[self.inline(c.strip(), source) for c in s.strip("|").split("|")] for s in rows]
                separator = len(rows) > 1 and re.fullmatch(r"[|: -]+", rows[1])
                body = cells[2:] if separator else cells[1:]
                table = '<table><thead><tr>' + "".join(f"<th scope=\"col\">{c}</th>" for c in cells[0]) + "</tr></thead><tbody>"
                table += "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in body)
                output.append('<div class="table">' + table + '</tbody></table></div>')
            elif match := re.fullmatch(r"\[\[figure:([\w-]+)\]\]", line):
                key = match[1]
                if key == "interface" and (EDITION / "login.png").is_file():
                    image = data_url((EDITION / "login.png").read_bytes(), "image/png")
                    self.figure_count += 1
                    # Центры полей и кнопки на снимке 1440 × 900.
                    marks = "".join(f'<span style="top:{y / 9:.2f}%">{n}</span>'
                                    for n, y in enumerate((399, 491, 583, 655), 1))
                    output.append(f'<figure class="capture"><div class="capture-view">'
                                  f'<img src="{image}" alt="Страница входа в AuditLedger">{marks}</div>'
                                  f'<figcaption>Рисунок {self.figure_count}. Форма входа в AuditLedger. '
                                  '1 — имя пользователя. 2 — пароль. 3 — код MFA при настроенном факторе. '
                                  '4 — подтверждение входа.</figcaption></figure>')
                elif key in CAPTURES:
                    capture = EDITION / "screenshots" / f"{key}.png"
                    if not capture.is_file():
                        capture = capture.with_suffix(".jpg")
                    mime = "image/png" if capture.suffix == ".png" else "image/jpeg"
                    image = data_url(capture.read_bytes(), mime)
                    title = html.escape(CAPTURES[key])
                    self.figure_count += 1
                    output.append(f'<figure class="capture"><img src="{image}" alt="{title}">'
                                  f'<figcaption>Рисунок {self.figure_count}. {title}. '
                                  'Демонстрационные данные.</figcaption></figure>')
                elif key == "interface":
                    output.append(self.figure("first-run"))
                else:
                    output.append(self.figure(key))
            elif match := re.fullmatch(r"\[\[include:([\w-]+)\]\]", line):
                output.append(self.blocks(INCLUDES[match[1]]))
            elif line == "[[tests]]":
                output.append(test_sections())
            elif line == "[[final-qa]]":
                output.append(final_qa_sections())
            elif match := re.fullmatch(r"(#{2,5}) (.+)", line):
                self.heading_count += 1
                self.heading_ids.setdefault(match[2], f"section-{self.heading_count}")
                level = min(len(match[1]) + 1, 6)
                output.append(f'<h{level} id="section-{self.heading_count}">{self.inline(match[2], source)}</h{level}>')
            elif re.match(r"^(?:- |\d+\. )", line):
                ordered = not line.startswith("- ")
                tag = "ol" if ordered else "ul"
                values = [re.sub(r"^(?:- |\d+\. )", "", line)]
                while i < len(lines) and re.match(r"^\d+\. " if ordered else r"^- ", lines[i]):
                    values.append(re.sub(r"^(?:- |\d+\. )", "", lines[i]))
                    i += 1
                start = line.partition(".")[0] if ordered else "1"
                marker = f' start="{start}"' if start != "1" else ""
                output.append(f"<{tag}{marker}>" + "".join(f"<li>{self.inline(v, source)}</li>" for v in values) + f"</{tag}>")
            elif not line.startswith("[["):
                output.append(f"<p>{self.inline(line, source)}</p>")
        return "\n".join(output)


def test_sections():
    rows = json.loads((EDITION / "tests.json").read_bytes())
    content = []
    for code, title, day, environment, action, expected, actual, evidence in rows:
        report = (EDITION / "test-evidence" / evidence).read_bytes()
        url = data_url(report, "application/json")
        fields = [("Время", day), ("Среда", environment), ("Выполнение", action),
                  ("Ожидаемое поведение и критерий", expected), ("Фактический результат", actual)]
        details = "".join(f"<dt>{k}</dt><dd>{html.escape(v)}</dd>" for k, v in fields)
        content.append(f'<section class="test" id="{code}"><h3>{code}. {html.escape(title)}</h3>'
                       f'<dl>{details}<dt>Статус</dt><dd><strong>PASS</strong></dd></dl>'
                       f'<p><a href="{url}" download="{evidence}">Скачать подтверждение</a></p></section>')
    return "\n".join(content)


def final_qa_evidence(code, row):
    """Проверяет sanitized-флаг, безопасный путь и SHA-256 финального evidence."""
    evidence = row.get("evidence")
    if not evidence or row.get("sanitized") is not True:
        raise ValueError(f"{code}: результат требует sanitized QA evidence")
    expected = row.get("evidence_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError(f"{code}: отсутствует корректный SHA-256 sanitized QA evidence")

    external = evidence.startswith("qa/evidence/")
    if external:
        evidence_root = QA_EVIDENCE.resolve()
        report = evidence_root / evidence.removeprefix("qa/evidence/")
    else:
        evidence_root = (EDITION / "test-evidence").resolve()
        report = evidence_root / evidence
    if report.is_symlink() or not report.resolve().is_relative_to(evidence_root) or not report.is_file():
        raise ValueError(f"{code}: sanitized QA evidence отсутствует или небезопасно")
    data = report.read_bytes()
    if sha(data) != expected:
        raise ValueError(f"{code}: SHA-256 sanitized QA evidence не совпадает")
    return report, data, external


def public_qa_reports(registry, directory):
    """Verify the published summaries against both the checksums and the private report registry."""
    sums = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if name in sums or not re.fullmatch(r"[a-z0-9-]+\.json", name):
            raise ValueError("Invalid public QA checksum list")
        sums[name] = digest

    def checked(name):
        path = directory / name
        if path.is_symlink() or path.resolve().parent != directory.resolve() or not path.is_file():
            raise ValueError("Invalid public QA report path")
        raw = path.read_bytes()
        if sha(raw) != sums.get(name):
            raise ValueError(f"SHA-256 mismatch for public QA report {name}")
        return raw

    manifest = json.loads(checked("manifest.json"))
    if (manifest["schema"] != "auditledger.public-evidence-manifest/1"
            or manifest["release"] != registry["release"]):
        raise ValueError("Unexpected public QA edition")
    rows = {row["id"]: row for row in registry["checks"] if row["status"] != "PENDING"}
    reports = {}
    used = {"manifest.json"}
    for entry in manifest["entries"]:
        code, name = entry["id"], entry["file"]
        if code in reports or code not in rows or name in used or name not in sums:
            raise ValueError("Unexpected or duplicate public QA report")
        raw = checked(name)
        report = json.loads(raw)
        row = rows[code]
        if (report["schema"] != "auditledger.public-qa-evidence/1"
                or report["release"] != registry["release"] or row.get("sanitized") is not True
                or entry["sha256"] != sums[name] or entry["status"] != row["status"]
                or any(report.get(k) != row.get(k) for k in ("id", "title", "status", "result", "note"))
                or any(item["source_evidence_sha256"] != row["evidence_sha256"] for item in (entry, report))):
            raise ValueError(f"{code}: public QA summary differs from the release registry")
        safe_source(name, raw)
        reports[code] = (name, raw)
        used.add(name)
    if set(sums) != used or reports.keys() != rows.keys():
        raise ValueError("Incomplete public QA evidence")
    return reports


def final_qa_sections(rows=None):
    """Use summaries only for the bundled registry in a checkout without an external archive."""
    public = None
    if rows is None:
        registry = json.loads((EDITION / "final-qa.json").read_text(encoding="utf-8"))
        rows = registry["checks"]
        if not QA_DIR_EXPLICIT and not QA_EVIDENCE.exists():
            public = public_qa_reports(registry, ROOT / "docs" / "qa-evidence")
    content = [
        "<h3>Реестр приёмки выпуска 1.0.0</h3>",
        "<p>Статусы относятся к сборке на дату выпуска. Повторные испытания следующих сборок "
        "описываются в отдельных протоколах.</p>",
    ]
    if public is not None:
        content.append("<p>Проверены опубликованные сводки и их соответствие реестру. "
                       "Исходные журналы в эту проверку не входили.</p>")
    for row in rows:
        code = row["id"]
        status = row["status"].upper()
        title = html.escape(row["title"])
        note = html.escape(row.get("note", ""))
        evidence_html = "<dd>Ожидается sanitized QA evidence; результат не заявлен.</dd>"
        if status != "PENDING":
            if status not in {"PASS", "FAIL", "BLOCKED"}:
                raise ValueError(f"Неподдерживаемый статус финальной QA {code}: {status}")
            if public is not None:
                evidence, data = public[code]
                url = data_url(data, "application/json")
                evidence_html = (f'<dd><a href="{url}" download="{evidence}">Скачать сводку проверки</a>'
                                 f'<br>SHA-256 <code class="hash">{sha(data)}</code></dd>')
            else:
                report, data, external = final_qa_evidence(code, row)
                evidence = row["evidence"]
                if external:
                    # Внешний JSON проверен по хешу, но его машинные пути не встраиваются в HTML.
                    evidence_html = (
                        f"<dd><code>{html.escape(evidence)}</code><br>SHA-256: "
                        f"<code class=\"hash\">{row['evidence_sha256']}</code><br>"
                        "Ссылка на sanitized QA evidence; содержимое не встраивается.</dd>"
                    )
                else:
                    safe_source(report.name, data)
                    url = data_url(data, "application/json")
                    evidence_html = (f'<dd><a href="{url}" download="{html.escape(evidence, quote=True)}">'
                                     "Скачать sanitized QA evidence</a></dd>")
        content.append(
            f'<section class="test final-qa" id="final-{html.escape(code, quote=True)}">'
            f"<h3>{html.escape(code)}. {title}</h3><dl><dt>Статус</dt>"
            f"<dd><strong>{status}</strong></dd><dt>Подтверждение</dt>{evidence_html}"
            f"<dt>Что необходимо зафиксировать</dt><dd>{note}</dd></dl></section>"
        )
    return "\n".join(content)


def feature_index():
    import ast

    def string_constants(tree):
        return {target.id: stmt.value.value for stmt in tree.body if isinstance(stmt, ast.Assign)
                and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)
                for target in stmt.targets if isinstance(target, ast.Name)}

    routes = []
    module_constants = {}
    for name in ("auditledger/app.py", "auditledger/server_ui.py", "auditledger/exchange_ui.py"):
        tree = ast.parse((ROOT / name).read_bytes())
        constants = string_constants(tree)
        imports = {alias.asname or alias.name: alias.name for item in tree.body
                   if isinstance(item, ast.ImportFrom) and item.level == 1 and item.module is None
                   for alias in item.names}

        def route_text(expr):
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                return expr.value
            if isinstance(expr, ast.Name):
                return constants[expr.id]
            if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id in imports:
                module = imports[expr.value.id]
                if module not in module_constants:
                    source = ROOT / "auditledger" / (module + ".py")
                    module_constants[module] = string_constants(ast.parse(source.read_bytes()))
                if expr.attr in module_constants[module]:
                    return module_constants[module][expr.attr]
            if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                return route_text(expr.left) + route_text(expr.right)
            raise ValueError(f"Unsupported route path in {name}: {ast.unparse(expr)}")

        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                if decorator.func.attr not in {"get", "post", "put", "patch", "delete"} or not decorator.args:
                    continue
                method = decorator.func.attr.upper()
                routes.append({"method": method, "route": route_text(decorator.args[0]), "handler": node.name,
                               "implementation": f"{name}:{node.lineno}", "manual": "#chapter-4"})
    return routes


def table_of_routes(routes, links):
    rows = []
    for row in routes:
        file, line = row["implementation"].rsplit(":", 1)
        rows.append(f'<tr><td>{row["method"]}</td><td><code>{html.escape(row["route"])}</code></td>'
                    f'<td><a href="{links[file]}-{line}">{row["handler"]}</a></td></tr>')
    return ('<h3>Карта маршрутов и точек входа</h3><p>Таблица выведена из декораторов приложения. '
            'Откройте обработчик для проверки аргументов, зависимости авторизации и формата ответа.</p>'
            '<div class="table"><table><thead><tr><th>Метод</th><th>Адрес</th><th>Обработчик</th></tr></thead>'
            '<tbody>' + "".join(rows) + '</tbody></table></div>')


def cli_reference():
    code = """
import argparse, json
from auditledger.__main__ import main
def render(parser, *args, **kwargs):
    subcommands = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    print(json.dumps({name: sub.format_help() for name, sub in subcommands.choices.items()}))
    raise SystemExit(0)
argparse.ArgumentParser.parse_args = render
main()
"""
    commands = json.loads(subprocess.check_output([sys.executable, "-c", code], cwd=ROOT, timeout=30))
    body = "".join(f'<h4>{html.escape(name)}</h4><pre class="command">{html.escape(usage)}</pre>'
                   for name, usage in commands.items())
    return len(commands), "<h3>Параметры CLI AuditLedger при запуске из исходников (Python)</h3>" + body


def chapter(number, title, body):
    return (f'<section class="chapter" id="chapter-{number}"><header class="chapter-head">'
            f'<small>Глава {number:02}</small><h2>{html.escape(title)}</h2></header>'
            f'<div class="body">{body}<p class="back"><a href="#contents">К содержанию</a></p></div></section>')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "docs/manual")
    parser.add_argument("--commit", help="Use exact source bytes from this Git commit")
    parser.add_argument("--date", default="28 декабря 2026")
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    source = list(source_files(args.commit))
    inventory, links, listings = source_listing(source, output)
    manifest = (output / "source-manifest.sha256").read_bytes()
    digest = sha(manifest)
    renderer = Renderer(links)
    routes = feature_index()
    command_count, cli = cli_reference()
    json_file(output / "feature-index.json", routes)
    tests = json.loads((EDITION / "tests.json").read_bytes())
    test_evidence = output / "test-evidence"
    test_evidence.mkdir(exist_ok=True)
    for evidence in sorted({row[-1] for row in tests}):
        (test_evidence / evidence).write_bytes((EDITION / "test-evidence" / evidence).read_bytes())
    chapters = []
    for number, (name, title) in enumerate(CHAPTERS[:-1], 1):
        body = renderer.blocks(EDITION / name)
        if number == 1:
            body += renderer.figure("network")
        if number == 4:
            body += table_of_routes(routes, links) + cli
        chapters.append(chapter(number, title, body))
    groups = sorted({Path(item["path"]).parts[0] for item in inventory if "/" in item["path"]})
    tree = "<ul>" + "".join(f"<li><code>{html.escape(group)}/</code></li>" for group in groups) + "</ul>"
    license_text = html.escape((ROOT / "LICENSE").read_text(encoding="utf-8"))
    appendix = (renderer.figure("modules") + "<h3>Дерево каталогов</h3>" + tree
                + '<h3>Проверка файлов</h3><p>Распакуйте ZIP в отдельную папку. В Linux выполните '
                '<code>sha256sum -c source-manifest.sha256</code>, предварительно положив манифест рядом с корнем архива. '
                'В Windows получите хеш файла через <code>Get-FileHash -Algorithm SHA256 -LiteralPath ПУТЬ</code> '
                'и сравните его с записью манифеста.</p><p>Точные байты, BOM и окончания строк доступны в ZIP. '
                'Для HTML окончания строк приведены к LF. В снимок входят исходники и статические ресурсы. '
                'Журналы стенда, базы, сборки, окружения, кэши и сгенерированное руководство исключены.</p>'
                f'<p>SHA‑256 манифеста исходного снимка <code class="hash">{digest}</code>.</p>'
                f'<p><a download="source-manifest.sha256" href="{data_url(manifest, "text/plain")}">'
                'Скачать манифест исходников</a></p>'
                '<div class="tools"><label for="source-filter">Фильтр по пути</label> '
                '<input type="search" id="source-filter"> <button id="open">Раскрыть листинги</button> '
                '<button id="close">Свернуть листинги</button></div>'
                + "".join(listings) + f"<h3>Лицензия MIT</h3><pre>{license_text}</pre>")
    chapters.append(chapter(6, CHAPTERS[-1][1], appendix))
    entries = "".join(f'<li><a href="#chapter-{i}"><span>{i:02}</span>{html.escape(title)}</a></li>'
                      for i, (_, title) in enumerate(CHAPTERS, 1))
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    commit = git("rev-parse", args.commit).decode().strip() if args.commit else "Состояние рабочей копии"
    topics = (
        "Что меняет миграция 053",
        "Время сбора и время сохранения",
        "Если список изменился между страницами",
        "Как читать сравнение и выгрузку Windows OVAL",
        "Что показала сверка с ScanOVAL",
        "Что стало с 86 строками",
    )
    shortcuts = "".join(f'<li><a href="#{renderer.heading_ids[topic]}">{html.escape(topic)}</a></li>'
                        for topic in topics)
    mappings = {"TOPICS": shortcuts, "VERSION": version, "DATE": html.escape(args.date), "COMMIT": html.escape(commit),
                "TOC": entries, "CHAPTERS": "\n".join(chapters),
                "COVER": (EDITION / "cover.svg").read_text(encoding="utf-8"),
                "FONT": data_url((ROOT / "auditledger/static/inter.ttf").read_bytes(), "font/ttf")}
    template = (EDITION / "manual-template.html").read_text(encoding="utf-8")
    guide = re.sub(r"@@([A-Z]+)@@", lambda m: mappings[m[1]], template)
    (output / "manual.html").write_bytes(guide.encode("utf-8"))
    exact = [item for item in inventory if "lines" in item]
    json_file(output / "build-summary.json", {"version": version, "commit": commit,
              "files": len(inventory), "listings": len(exact), "lines": sum(x["lines"] for x in exact),
              "routes": len(routes), "commands": command_count, "tested": len(tests), "figures": renderer.figure_count})


if __name__ == "__main__":
    main()
