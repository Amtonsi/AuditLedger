from .applicability import RULESET, Inventory, evaluate


def run(scenario):
    product = {"vendor": "Example Labs", "product": "ExampleServer", "platform": "linux",
               "origin": "upstream", "version": "2.4.4",
               "components": {"sample_feature": True}, "patches": {"EX-2026-001": False}}
    rule = {"vendor": "Example Labs", "product": "ExampleServer", "platform": "linux", "origin": "upstream",
            "advisory": "EX-2026-001 · учебное уведомление", "version": "2.4.0", "less_than_or_equal": "2.4.6",
            "version_type": "semver", "status": "affected",
            "conditions": [{"fact": "components", "key": "sample_feature", "expected": True},
                           {"fact": "patches", "key": "EX-2026-001", "expected": False}]}
    if scenario == "patched":
        product["patches"]["EX-2026-001"] = True
    if scenario == "incomplete":
        product["patches"].clear()
    inventory = Inventory.model_validate({
        "schema_version": 1, "asset": "Учебный узел", "captured_at": "2025-01-01T12:00:00Z",
        "method": "synthetic", "completeness": "partial" if scenario == "incomplete" else "complete",
        "collection_detail": "Состояние исправления неизвестно" if scenario == "incomplete" else None,
        "checks": [{"reference": "CVE-2099-0001", "product": product, "rule": rule}],
    })
    return {"asset": inventory.asset, "ruleset": RULESET, "inventory": inventory.model_dump(mode="json"),
            "results": evaluate(inventory, {})}
