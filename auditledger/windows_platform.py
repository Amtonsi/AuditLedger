"""Определяет платформы Windows по независимым фактам об операционной системе."""

import re
from dataclasses import dataclass


CLIENT_BUILDS = {
    (5, 1): {2600: ("Windows XP", "")},
    (5, 2): {3790: ("Windows XP Professional x64", "")},
    (6, 1): dict.fromkeys((7600, 7601), ("Windows 7", "")),
    (6, 3): {9600: ("Windows 8.1", "")},
    (10, 0): {
        **{build: ("Windows 10", release) for build, release in {
            10240: "1507", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709", 17134: "1803",
            17763: "1809", 18362: "1903", 18363: "1909", 19041: "2004", 19042: "20H2", 19043: "21H1",
            19044: "21H2", 19045: "22H2",
        }.items()},
        **{build: ("Windows 11", release) for build, release in {
            22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2",
        }.items()},
    },
}
SERVER_BUILDS = {
    (5, 2): {3790: "Windows Server 2003"},
    (6, 0): dict.fromkeys((6000, 6001, 6002, 6003), "Windows Server 2008"),
    (6, 1): dict.fromkeys((7600, 7601), "Windows Server 2008 R2"),
    (6, 2): {9200: "Windows Server 2012"},
    (6, 3): {9600: "Windows Server 2012 R2"},
    (10, 0): {
        14393: "Windows Server 2016", 17763: "Windows Server 2019",
        20348: "Windows Server 2022", 26100: "Windows Server 2025",
    },
}
ARCHITECTURES = {
    "x86": "x86", "32-bit": "x86", "32-bit systems": "x86", "32-разрядная": "x86",
    "x64": "x64", "amd64": "x64", "64-bit": "x64", "x64-based systems": "x64", "64-разрядная": "x64",
    "arm64": "arm64", "arm64-based systems": "arm64",
    "ia64": "ia64", "itanium-based systems": "ia64",
}
ARCHITECTURE_LABELS = {
    "x86": ("32-bit Systems", "x86"), "x64": ("x64-based Systems", "x64"),
    "arm64": ("ARM64-based Systems", "ARM64"), "ia64": ("Itanium-based Systems",),
}
VERSION = re.compile(r"([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,6})(?:\.[0-9]{1,10})?")
CLIENT_CAPTION = re.compile(r"(?<!\w)Windows [1-9][0-9]?(?![.\w])", re.IGNORECASE)
SERVER_CAPTION = re.compile(r"(?<!\w)Windows Server [0-9]{4}(?: R2)?(?![.\w])", re.IGNORECASE)
DISPLAY_VERSION = re.compile(r"(?:[0-9]{2}H[12]|[0-9]{4})")


@dataclass(frozen=True)
class WindowsPlatform:
    family: str
    release_label: str
    build: tuple[int, int, int]
    architecture: str
    role: str
    service_pack: int | None
    revision: int | None
    installation_type: str = ""

    @property
    def product(self):
        return f"{self.family} Version {self.release_label}" if self.release_label else self.family

    @property
    def installed(self):
        return (*self.build, self.revision) if self.revision is not None else None

    def names(self):
        names = {self.product, self.family}
        if self.release_label:
            names.add(f"{self.family} {self.release_label}")
        if self.family == "Windows XP Professional x64":
            names.add("Windows XP Professional x64 Edition")
        if self.service_pack:
            names |= {f"{name} Service Pack {self.service_pack}" for name in names} | {
                f"{name} SP{self.service_pack}" for name in names}
        if self.installation_type == "server core":
            names |= {f"{name} (Server Core installation)" for name in names}
        names |= {f"{name} for {arch}" for name in names for arch in ARCHITECTURE_LABELS[self.architecture]}
        return {name.casefold() for name in names}


def identify(release, build, architecture, role, caption, *, service_pack=None, revision=None,
             installation_type="", display_version=""):
    match = VERSION.fullmatch(release) if isinstance(release, str) else None
    arch = ARCHITECTURES.get(str(architecture).strip().casefold())
    if not match or str(build) != match[3] or not arch:
        return None
    major, minor, number = map(int, match.groups())
    version = (major, minor)
    caption = " ".join(re.sub(r"\((?:r|tm)\)|[®™]", "", caption, flags=re.IGNORECASE).split())
    if role == "workstation":
        profile = CLIENT_BUILDS.get(version, {}).get(number)
        if profile is None and major >= 10 and (reported := CLIENT_CAPTION.search(caption)):
            # Использовать указанный выпуск для новых сборок. Одна базовая сборка может
            # использоваться несколькими выпусками в разных каналах обслуживания.
            observed = str(display_version).strip().upper()
            profile = (reported[0].title(), observed if DISPLAY_VERSION.fullmatch(observed) else "")
        if (not profile or arch == "ia64" or (version == (5, 1) and arch != "x86")
                or (version == (5, 2) and arch != "x64") or (major < 10 and arch == "arm64")
                or (profile[0] == "Windows 11" and arch == "x86")):
            return None
        family, label = profile
    elif role in ("server", "domain_controller"):
        family = SERVER_BUILDS.get(version, {}).get(number)
        if family is None and major >= 10 and (reported := SERVER_CAPTION.search(caption)):
            family = reported[0].title()
        if (not family or (version >= (6, 1) and arch == "x86")
                or (version >= (6, 2) and arch == "ia64") or arch == "arm64"):
            return None
        if family == "Windows Server 2003" and re.search(r"\bR2\b", caption, re.IGNORECASE):
            family += " R2"
        label = ""
    else:
        return None
    caption = caption.casefold()
    caption_name = "windows xp" if family == "Windows XP Professional x64" else family.casefold()
    if caption and not re.search(rf"(?<!\w){re.escape(caption_name)}(?![.\w])", caption):
        return None
    if family in ("Windows Server 2008", "Windows Server 2012") and f"{caption_name} r2" in caption:
        return None
    return WindowsPlatform(family, label, (major, minor, number), arch, role, service_pack, revision, installation_type)


def from_report(report):
    section = report.get("audit", {}).get("sections", {}).get("build", {})
    facts = section.get("value", {}) if section.get("status") in ("collected", "partial", None) else {}
    role = report.get("role")
    product_type = report.get("product_type")
    if product_type == 2 and role == "server":
        role = "domain_controller"
    if product_type in (1, 2, 3) and role != {1: "workstation", 2: "domain_controller", 3: "server"}[product_type]:
        return None
    release = report.get("release")
    build = report.get("build") or facts.get("build")
    architecture = report.get("architecture")
    caption = report.get("os") or ""
    # В старых сохранённых отчётах Windows 10 был только независимо измеренный раздел сборки.
    if role in (None, "unknown") and not release and build == 19045 and facts.get("display_version") == "22H2":
        role, release, caption = "workstation", "10.0.19045", "Windows 10"
    revision = report.get("revision", facts.get("revision"))
    revision = revision if type(revision) is int and 0 <= revision < 2**32 else None
    service_pack = report.get("service_pack")
    service_pack = service_pack if type(service_pack) is int and 0 <= service_pack <= 3 else None
    if facts.get("build") is not None and str(build) != str(facts["build"]):
        return None
    installation = report.get("installation_type", "")
    display = report.get("display_version")
    observed = facts.get("display_version")
    display, observed = (value.strip().upper() if isinstance(value, str) else "" for value in (display, observed))
    if display and observed and display != observed:
        return None
    return identify(release, build, architecture, role, caption, service_pack=service_pack, revision=revision,
                    installation_type=str(installation).casefold(), display_version=display or observed)
