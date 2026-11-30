from datetime import datetime, timezone

from .model import Snapshot


def snapshot(scenario):
    facts = {
        f"windows.firewall.{profile}": {"state": "observed", "value": True}
        for profile in ("domain", "private", "public")
    }
    if scenario == "public-firewall-disabled":
        facts["windows.firewall.public"]["value"] = False
    elif scenario == "public-firewall-unreadable":
        facts["windows.firewall.public"] = {"state": "denied"}
    elif scenario != "baseline":
        raise ValueError("Unknown training scenario")
    return Snapshot.model_validate({
        "schema_version": 1, "platform": "windows", "collector": "synthetic-test/1",
        "captured_at": datetime.now(timezone.utc), "os_release": "simulation",
        "architecture": "x86_64", "facts": facts,
    })
