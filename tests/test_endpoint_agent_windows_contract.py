import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi import HTTPException

from auditledger import endpoint_agents


class _Result:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class _Database:
    def __init__(self, pending):
        self.pending = pending

    def execute(self, query, _params=()):
        normalized = " ".join(query.split())
        if normalized.startswith("SELECT id FROM endpoint_collectors"):
            return _Result({"id": "agent-id"})
        if normalized.startswith("SELECT r.id, r.project_id, r.operation_id"):
            return _Result(self.pending)
        return _Result()


class EndpointAgentWindowsContractTests(unittest.TestCase):
    def accept(self, registered, *, release, build, role="workstation"):
        now = datetime.now(timezone.utc)
        agent = {
            "id": "agent-id",
            "project_id": "project-id",
            "credential_sha256": "credential-digest",
            "asset": "192.168.152.142",
            "hostname": "LEGACY-AGENT",
            "platform": "windows",
            "windows_version": registered,
        }
        pending = {
            "id": "request-id",
            "project_id": "project-id",
            "operation_id": "operation-id",
            "created_at": now,
            "status": "leased",
            "report": None,
            "sha256": None,
        }
        report = {
            "release": release,
            "build": build,
            "role": role,
            "os": "legacy Windows fixture",
            "facts_captured_at": now.isoformat(),
        }
        with (
            patch.object(endpoint_agents, "connect", return_value=nullcontext(_Database(pending))),
            patch.object(endpoint_agents.node_sources, "unpack_snapshot", return_value=b"snapshot"),
            patch.object(endpoint_agents.folder_snapshots, "parse", return_value=report),
            patch.object(endpoint_agents.snapshot_storage, "load_key", return_value=None),
        ):
            return endpoint_agents.accept(agent, "request-id", b"compressed")

    def test_registered_windows_7_and_legacy_xp_snapshots_are_accepted(self):
        for registered, release, build in (
            ("7", "6.1.7601", "7601"),
            ("XP", "5.1.2600", "2600"),
        ):
            with self.subTest(registered=registered):
                try:
                    result = self.accept(registered, release=release, build=build)
                except HTTPException as exc:
                    self.fail(f"registered Windows {registered} snapshot was rejected: {exc.status_code}")
                self.assertEqual(result, {"saved": True})

    def test_registered_windows_family_still_validates_release_build_and_role(self):
        cases = (
            ("7", "5.1.2600", "2600", "workstation"),
            ("7", "6.1.7600", "7600", "workstation"),
            ("7", "6.1.7601", "7600", "workstation"),
            ("7", "6.1.7601", "7601", "server"),
            ("XP", "6.1.7601", "7601", "workstation"),
            ("XP", "5.2.3790", "3790", "workstation"),
            ("xp", "5.1.2600", "2600", "workstation"),
            ("8", "6.2.9200", "9200", "workstation"),
        )
        for registered, release, build, role in cases:
            with self.subTest(registered=registered, release=release, build=build, role=role):
                with self.assertRaises(HTTPException) as raised:
                    self.accept(registered, release=release, build=build, role=role)
                self.assertEqual(raised.exception.status_code, 422)


if __name__ == "__main__":
    unittest.main()
