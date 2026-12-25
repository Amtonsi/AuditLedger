from __future__ import annotations

import argparse
from html.parser import HTMLParser
import json
from pathlib import Path
import re


class ControlInventory(HTMLParser):
    def __init__(self, template: str) -> None:
        super().__init__(convert_charrefs=True)
        self.template = template
        self.controls: list[dict] = []
        self.stack: list[dict] = []
        self.form_action: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "form":
            self.form_action = attributes.get("action")
        if tag == "input" and (attributes.get("type") or "").lower() == "submit":
            self._add(tag, "submit", attributes.get("value") or "Submit", attributes, self.getpos()[0])
        if tag not in {"button", "summary"}:
            return
        line, _ = self.getpos()
        control = self._add(tag, tag, "", attributes, line)
        self.stack.append(control)

    def _add(self, tag: str, kind: str, label: str, attributes: dict, line: int) -> dict:
        control = {
            "template": self.template,
            "line": line,
            "tag": tag,
            "kind": kind,
            "label": label,
            "type": attributes.get("type"),
            "action": attributes.get("formaction") or self.form_action,
            "dynamic": any("{{" in str(value) or "{%" in str(value) for value in attributes.values()),
            "disabled": "disabled" in attributes,
            "submit": kind == "submit" or (tag == "button" and (attributes.get("type") or "submit").lower() == "submit"),
            "explicit_submit": kind == "submit" or (tag == "button" and (attributes.get("type") or "").lower() == "submit"),
        }
        self.controls.append(control)
        return control

    def handle_data(self, data: str) -> None:
        if self.stack:
            self.stack[-1]["label"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.form_action = None
        if self.stack and self.stack[-1]["tag"] == tag:
            control = self.stack.pop()
            control["label"] = re.sub(r"\s+", " ", control["label"]).strip()


def collect(templates: Path) -> list[dict]:
    result = []
    for path in sorted(templates.glob("*.html")):
        parser = ControlInventory(path.name)
        parser.feed(path.read_text(encoding="utf-8"))
        result.extend(parser.controls)
    for index, control in enumerate(result, 1):
        control["inventory_id"] = f"control-{index:03d}"
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--templates", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    controls = collect(args.templates)
    payload = {
        "template_count": len(list(args.templates.glob("*.html"))),
        "control_count": len(controls),
        "occurrence_count": len(controls) + sum(control["explicit_submit"] and control["tag"] == "button" for control in controls),
        "counts": {
            "button": sum(control["tag"] == "button" for control in controls),
            "summary": sum(control["tag"] == "summary" for control in controls),
            "submit": sum(control["explicit_submit"] for control in controls),
        },
        "controls": controls,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
