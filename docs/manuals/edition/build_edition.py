"""Build the standalone AuditLedger edition and its exact source snapshot."""

import argparse
import base64
import hashlib
import html
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

EDITION = Path(__file__).resolve().parent
ROOT = EDITION.parents[2]
sys.path.insert(0, str(EDITION.parent))
from build import ROOT_FILES, SOURCE_ROOTS, TEXT_SUFFIXES, file_description, list_symbols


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
}
SECRET = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|"
                    rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{36,}|"
                    rb"AKIA[A-Z0-9]{16}|AGE-SECRET-KEY-[A-Z0-9]{30,}|sk-proj-[A-Za-z0-9_-]{30,})\b")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_source(path, data):
    own = {"docs/manuals/build.py", "docs/manuals/edition/build_edition.py", "tests/test_integration.py"}
    if path not in own and SECRET.search(data):
        raise ValueError(f"Review the secret marker in {path}")
    return data


def json_file(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def data_url(data, media):
    return f"data:{media};base64,{base64.b64encode(data).decode('ascii')}"


CAPTURES = {
    "home": "Стартовая с общими проектами",
    "workspace": "Обзор проекта и навигация",
    "tasks": "Задания, расписание и журнал запусков",
    "topology": "Топология и типы узлов",
    "observations": "Источники сетевых наблюдений",
    "analysis": "Ручной анализ и выбор сетевого инструмента",
    "segmentation": "Наблюдаемые связи и правила сегментации",
    "inventory": "Инвентаризация, фильтры и открытый отчёт",
    "monitor": "Контроль новых и изменившихся узлов",
    "coverage": "Раздел покрытия",
    "reports": "Таблица отчётов узлов",
    "snapshot-folder": "Снимки из папки, подписи и результаты оценки",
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
    parts = path.parts
    if not parts or any(x in {".git", "__pycache__", "target", ".venv", ".playwright-cli"} for x in parts):
        return False
    if path.suffix in {".pyc", ".key", ".age", ".pcap", ".pcapng", ".log", ".zip", ".exe"}:
        return False
    if path.name in ROOT_FILES and len(parts) == 1:
        return True
    if parts[0] in (*SOURCE_ROOTS, "scripts"):
        return True
    if parts[0] == "docs" and parts[1] not in {"acceptance", "manual"}:
        return True
    return False


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def source_files(commit):
    if commit:
        names = git("ls-tree", "-r", "--name-only", "-z", commit).decode("utf-8").split("\0")
        for name in names:
            if name and selected(Path(name)):
                yield name, safe_source(name, git("show", f"{commit}:{name}"))
        return
    names = git("ls-files", "-c", "-o", "--exclude-standard", "-z").decode("utf-8").split("\0")
    for name in sorted(set(names)):
        file = ROOT / name
        if name and selected(Path(name)) and file.is_file() and not file.is_symlink():
            yield name, safe_source(name, file.read_bytes())


def source_listing(source, output):
    inventory, sections, links = [], [], {}
    sums = []
    with ZipFile(output / "source-snapshot.zip", "w", ZIP_DEFLATED, compresslevel=9) as archive:
        for offset, (name, data) in enumerate(source, 1):
            path = Path(name)
            key = f"source-{offset}"
            label = html.escape(name)
            description = file_description(path)
            row = {"path": name, "component": path.parts[0], "type": path.suffix or path.name,
                   "purpose": description, "bytes": len(data), "sha256": sha(data)}
            archive.writestr(name, data)
            sums.append(f"{row['sha256']}  {name}\n")
            if path.suffix in TEXT_SUFFIXES | {".cmd", ".bat", ".lock", ".vbs", ".wxs"} or name in ROOT_FILES:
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
            else:
                body = "<p>Файл можно проверить и извлечь из архива исходного снимка.</p>"
            sections.append(f'<details class="source" id="{key}" data-path="{label}"><summary>{label}'
                            f'</summary><div class="source-body"><p>{row["bytes"]} байт · '
                            f'<code class="hash">{row["sha256"]}</code></p>{body}</div></details>')
            inventory.append(row)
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

    def inline(self, value, source):
        pattern = r"(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))"
        result = []
        for part in re.split(pattern, value):
            if part.startswith("`") and part.endswith("`"):
                result.append(f"<code>{html.escape(part[1:-1])}</code>")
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
                    marks = "".join(f'<span style="top:{y}%">{n}</span>' for n, y in enumerate((46, 55, 64, 71), 1))
                    output.append(f'<figure class="capture"><div class="capture-view">'
                                  f'<img src="{image}" alt="Фактическая страница входа">{marks}</div>'
                                  f'<figcaption>Рисунок {self.figure_count}. Форма входа установленного AuditLedger. '
                                  '1 — имя пользователя. 2 — пароль. 3 — код MFA при настроенном факторе. '
                                  '4 — подтверждение входа.</figcaption></figure>')
                elif key in CAPTURES:
                    image = data_url((EDITION / "screenshots" / f"{key}.jpg").read_bytes(), "image/jpeg")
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
            elif match := re.fullmatch(r"(#{2,5}) (.+)", line):
                self.heading_count += 1
                level = min(len(match[1]) + 1, 6)
                output.append(f'<h{level} id="section-{self.heading_count}">{self.inline(match[2], source)}</h{level}>')
            elif re.match(r"^(?:- |\d+\. )", line):
                ordered = not line.startswith("- ")
                tag = "ol" if ordered else "ul"
                values = [re.sub(r"^(?:- |\d+\. )", "", line)]
                while i < len(lines) and re.match(r"^\d+\. " if ordered else r"^- ", lines[i]):
                    values.append(re.sub(r"^(?:- |\d+\. )", "", lines[i]))
                    i += 1
                output.append(f"<{tag}>" + "".join(f"<li>{self.inline(v, source)}</li>" for v in values) + f"</{tag}>")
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
    return len(commands), "<h3>Параметры CLI AuditLedger</h3>" + body


def chapter(number, title, body):
    return (f'<section class="chapter" id="chapter-{number}"><header class="chapter-head">'
            f'<small>Глава {number:02}</small><h2>{html.escape(title)}</h2></header>'
            f'<div class="body">{body}<p class="back"><a href="#contents">К содержанию</a></p></div></section>')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "docs/manual")
    parser.add_argument("--commit", help="Use exact source bytes from this Git commit")
    parser.add_argument("--date", default="01 декабря 2026")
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
    mappings = {"VERSION": version, "DATE": html.escape(args.date), "COMMIT": html.escape(commit),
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
