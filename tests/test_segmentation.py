import json
import unittest

from pydantic import ValidationError

from auditledger import network, segmentation
from auditledger.sources.base import CatalogError


class SegmentationTests(unittest.TestCase):
    def test_demo_has_three_outcomes_and_preserves_log_lines(self):
        report = network.parse_report("zeek-conn", segmentation.EXAMPLE_LOG.replace(b"\n", b"\r\n\r\n"))
        result = segmentation.evaluate(segmentation.example_policy(), report["tcp_evidence"])
        self.assertEqual((result["log_rows"], result["established_rows"]), (3, 2))
        violation, observed, unknown = result["outcomes"]
        self.assertEqual([x["status"] for x in (violation, observed, unknown)], ["violation", "observed", "unknown"])
        self.assertEqual(violation["samples"], [{"src": "192.0.2.10", "dst": "192.0.2.80", "port": 8443,
                                                "state": "SF", "line": 1}])
        self.assertEqual(observed["samples"][0]["line"], 3)
        self.assertEqual(unknown["samples"], [])

    def test_evidence_requires_tcp_handshake_and_preserves_direction_ipv6(self):
        base = {"id.orig_h": "2001:db8:2::2", "id.resp_h": "2001:db8:1::1", "id.resp_p": 443,
                "proto": "tcp", "conn_state": "SF", "history": "ShADadfF"}
        cases = [{}, {"proto": "udp"}, {"conn_state": "S0"}, {"conn_state": "REJ"}, {"conn_state": "OTH"},
                 {"history": "Sh"}, {"history": "hAS"}, {"history": "ShA^"}, {"history": "ShAx"}, {"history": None},
                 {"id.resp_p": True}, {"id.resp_p": "443"}, {"id.resp_p": 65536}]
        data = "\n".join(json.dumps({**base, **change}) for change in cases).encode()
        report = network.parse_report("zeek-conn", data)
        self.assertEqual(report["edges"][0]["connections"], len(cases))
        evidence = report["tcp_evidence"]
        self.assertEqual(evidence["established"], [
            {"src": "2001:db8:2::2", "dst": "2001:db8:1::1", "port": 443, "state": "SF", "line": 1},
        ])
        policy = segmentation.Policy.model_validate({"schema_version": 1, "name": "IPv6", "rules": [
            {"name": "Forward", "src": "2001:db8:2::/64", "dst": "2001:db8:1::/64", "expected": "deny"},
            {"name": "Reverse", "src": "2001:db8:1::/64", "dst": "2001:db8:2::/64", "expected": "deny"},
            {"name": "Different family", "src": "192.0.2.0/24", "dst": "198.51.100.0/24", "expected": "deny"},
        ]})
        self.assertEqual([row["status"] for row in segmentation.evaluate(policy, evidence)["outcomes"]],
                         ["violation", "unknown", "unknown"])
        self.assertEqual(segmentation.evaluate(policy, None)["outcomes"][0]["reason"], "no_directional_evidence")

    def test_policy_limits_and_conflicting_expectations(self):
        policy = segmentation.example_policy().model_dump(mode="json")
        self.assertEqual(segmentation.parse(json.dumps(policy).encode("utf-8-sig")).rules[0].dst_port, 8443)
        with self.assertRaises(CatalogError):
            segmentation.parse(b'{"rules":[],"rules":[]}')
        with self.assertRaises(CatalogError):
            segmentation.parse(b"x" * (segmentation.MAX_POLICY + 1))
        with self.assertRaises(ValidationError):
            segmentation.Policy.model_validate({**policy, "schema_version": True})
        for change in ({"src": "192.0.2.1/24"}, {"src": "2001:db8::1"}, {"dst_port": True},
                       {"dst_port": None}, {"expected": "allow", "dst_port": 8443},
                       {"name": policy["rules"][0]["name"]}):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                segmentation.Policy.model_validate({**policy, "rules": [
                    *policy["rules"][:2], {**policy["rules"][2], **change},
                ]})
