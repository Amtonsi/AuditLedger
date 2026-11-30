import re
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .base import CatalogError, Record, json_document


BASE = "https://bduasutp.fstec.ru"
PAGE = BASE + "/#/vulnerabilities"
SECTION_LABELS = {
    "vulnerabilities-software": "ПО и промышленные протоколы",
    "vulnerabilities-settings": "Настройки и конфигурации",
    "vulnerabilities-web-apps": "Веб-приложения",
}
SOFTWARE_PATH = "/bdu-service/api/v1/software-vulnerabilities"
SOFTWARE_KIND = "industrial_software_vulnerability"
SOFTWARE_CODE = r"BDA:[0-9]{4}-[0-9]{1,12}"
UUID_PATTERN = r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}"
SOFTWARE_FIELDS = (
    "possible_mitigation_measure", "repair_information", "source_links", "other_information",
    "cvssv2_vector", "cvssv3_vector", "discovered_at", "publication_at", "vulnerability_severity_levels",
    "software_versions", "software_manufacturers", "equipments", "equipment_types", "hardware_platforms",
)
CARDS = {
    "c010.html": BASE + "/vulnerabilities-settings/f1646ba6-d934-43d2-807a-b7053e0befb9",
    "w002.html": BASE + "/vulnerabilities-web-apps/856f8649-20ea-4719-8c0d-81926433ab09",
}
KINDS = {
    "vulnerabilities-settings": ("configuration_weakness", "C"),
    "vulnerabilities-web-apps": ("web_application_weakness", "W"),
}
CARD_PATH = re.compile(rf"/(vulnerabilities-settings|vulnerabilities-web-apps)/{UUID_PATTERN}")


def software_url(page):
    return f"{BASE}{SOFTWARE_PATH}?current_page={page}"


def request_headers(url):
    return {"Accept": "application/json"} if url.startswith(f"{BASE}{SOFTWARE_PATH}?") else {}


def software_page(data, page):
    if not 0 < len(data) <= 2 * 1024**2:
        raise CatalogError("Страница ПО и промышленных протоколов БДА превышает допустимый размер.")
    document = json_document(data)
    if (not isinstance(document, dict) or type(document.get("current_page")) is not int
            or document["current_page"] != page):
        raise CatalogError("БДА вернул неверную страницу ПО и промышленных протоколов.")
    per, total, last = (document.get(key) for key in ("per_page", "total", "last_page"))
    if (type(per) is not int or not 1 <= per <= 20 or type(total) is not int or total <= 0
            or type(last) is not int or last != (total + per - 1) // per or not 1 <= page <= last):
        raise CatalogError("Метаданные страниц ПО и промышленных протоколов БДА изменились.")
    rows = document.get("data")
    if not isinstance(rows, list) or len(rows) != min(per, total - (page - 1) * per):
        raise CatalogError("Страница ПО и промышленных протоколов БДА неполная.")
    return (per, total, last), rows


def software_documents(fetch, limit):
    first = fetch(software_url(1))
    expected, _ = software_page(first, 1)
    last = expected[2]
    if last > limit:
        raise CatalogError("Число страниц ПО и промышленных протоколов БДА превышает предел пакета.")
    seen = set()

    def document(page, data):
        current, _ = software_page(data, page)
        if current != expected:
            raise CatalogError("Число записей БДА изменилось во время загрузки. Повторите обновление.")
        url = software_url(page)
        identifiers = {record.external_id for record in parse_software(data, url, page)}
        if seen.intersection(identifiers):
            raise CatalogError("Карточка БДА встретилась на нескольких страницах. Повторите обновление.")
        seen.update(identifiers)
        return f"software-page-{page:04}.json", url, data

    yield document(1, first)
    with ThreadPoolExecutor(max_workers=4) as pool:
        pages = range(2, last + 1)
        for page, data in zip(pages, pool.map(lambda number: fetch(software_url(number)), pages), strict=True):
            yield document(page, data)
    if len(seen) != expected[1]:
        raise CatalogError("Итоговое число записей ПО и промышленных протоколов БДА расходится с реестром.")


def parse_software(data, url, page):
    _, rows = software_page(data, page)
    seen = set()
    for item in rows:
        if not isinstance(item, dict):
            raise CatalogError("Неверная запись в разделе ПО и промышленных протоколов БДА.")
        identifier, external, title = (item.get(key) for key in ("id", "code", "title"))
        if (not isinstance(identifier, str) or not re.fullmatch(UUID_PATTERN, identifier)
                or not isinstance(external, str) or not re.fullmatch(SOFTWARE_CODE, external)
                or not isinstance(title, str) or not title.strip() or len(title) > 4096 or external in seen):
            raise CatalogError("Некорректная или повторная карточка ПО и промышленных протоколов БДА.")
        seen.add(external)
        fields = {key: item[key] for key in SOFTWARE_FIELDS if key in item}
        references = fields.get("source_links")
        matches = (re.findall(r"\b(?:CVE-[0-9]{4}-[0-9]{4,19}|BDU:[0-9]{4}-[0-9]{1,12})\b", references)
                   if isinstance(references, str) else [])
        yield Record(external, SOFTWARE_KIND, {
            "title": title.strip(), "description": item.get("description"),
            "url": f"{BASE}/#/vulnerabilities-software/{identifier}", "fields": fields,
            "relationships": [{"type": "related_to", "from": external, "to": ref}
                              for ref in sorted(set(matches))[:32]],
        })


def index_cards(data, category):
    links = set()

    class Index(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag != "a":
                return
            href = dict(attrs).get("href") or ""
            if href.startswith(BASE + "/"):
                href = href.removeprefix(BASE)
            match = CARD_PATH.fullmatch(href)
            if match and match.group(1) == category:
                links.add(href)

    try:
        parser = Index()
        parser.feed(data.decode("utf-8"))
        parser.close()
    except (UnicodeError, ValueError) as exc:
        raise CatalogError("Не удалось прочитать список карточек БДА.") from exc
    if not links:
        raise CatalogError(f"В списке БДА {category} не найдено карточек.")
    return {f"{category}-{path.rsplit('/', 1)[1]}.html": BASE + path for path in sorted(links)}


class Card(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.article = False
        self.article_count = 0
        self.section = ""
        self.parts = {"h1": [], "h2": [], "content": []}
        self.rows = {}
        self.cells = []
        self.cell = None
        self.links = []
        self.link = None
        self.script = False

    def handle_starttag(self, tag, attrs):
        if tag == "article":
            self.article = True
            self.article_count += 1
        if not self.article:
            return
        if tag in ("script", "style"):
            self.script = True
        if tag in self.parts:
            self.section = tag
        if tag == "tr":
            self.cells = []
            self.links = []
        if tag == "td":
            self.cell = []
        if tag == "a" and self.cell is not None:
            self.link = (dict(attrs).get("href", ""), [])

    def handle_endtag(self, tag):
        if tag == "article":
            self.article = False
        if not self.article:
            return
        if tag in ("script", "style"):
            self.script = False
        if tag == self.section:
            self.section = ""
        if tag == "td" and self.cell is not None:
            self.cells.append(" ".join("".join(self.cell).split()))
            self.cell = None
        if tag == "a" and self.link is not None:
            href, label = self.link
            self.links.append((href, "".join(label).strip()))
            self.link = None
        if tag == "tr" and len(self.cells) == 2:
            self.rows[self.cells[0]] = (self.cells[1], self.links)

    def handle_data(self, data):
        if not self.article or self.script:
            return
        if self.section:
            self.parts[self.section].append(data)
        if self.cell is not None:
            self.cell.append(data)
        if self.link is not None:
            self.link[1].append(data)


def parse(data, url):
    upstream = urlsplit(url)
    page = re.fullmatch(r"current_page=([1-9][0-9]{0,3})", upstream.query)
    if upstream.path == SOFTWARE_PATH and page and url == software_url(int(page.group(1))):
        yield from parse_software(data, url, int(page.group(1)))
        return
    match = CARD_PATH.fullmatch(upstream.path)
    if upstream.scheme != "https" or upstream.netloc != "bduasutp.fstec.ru" or not match:
        raise CatalogError("Unsupported BDA card URL")
    kind, prefix = KINDS[match.group(1)]
    card = Card()
    try:
        card.feed(data.decode("utf-8"))
        card.close()
    except (UnicodeError, ValueError) as exc:
        raise CatalogError("Unreadable BDA HTML card") from exc
    title, external, description = (
        " ".join(" ".join(card.parts[key]).split()) for key in ("h1", "h2", "content")
    )
    if (card.article_count != 1 or card.article or not title or not description
            or not re.fullmatch(rf"BDA:{prefix}[0-9]{{3,}}", external)
            or "Типы ошибок" not in card.rows):
        raise CatalogError("BDA card structure has changed or is incomplete")
    relationships = []
    for href, label in card.rows["Типы ошибок"][1]:
        if re.fullmatch(r"CWE-[0-9]+", label):
            relationships.append({"type": "related_to", "from": external,
                                  "to": "CWE-" + str(int(label[4:])), "url": href})
    for href, label in card.rows.get("Примеры записей уязвимостей в БДУ", ("", []))[1]:
        if re.fullmatch(r"BDU:[0-9]{4}-[0-9]+", label):
            relationships.append({"type": "example_of", "from": label, "to": external, "url": href})
    yield Record(external, kind, {
        "title": title, "description": description, "url": url,
        "relationships": relationships, "fields": {name: row[0] for name, row in card.rows.items()},
    })
