import io
import struct
import unittest
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace

from auditledger import coverage, nmap_diagnostics, packet_capture
from auditledger.network import MAX_REPORT, ReportError, parse_report
from auditledger.topology import build, layout_zones


NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///must-not-load.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="redacted">
  <host>
    <status state="up"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <address addr="2001:db8::10" addrtype="ipv6"/>
    <address addr="00:00:00:00:00:00" addrtype="mac"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table"/></port>
      <port protocol="tcp" portid="22"><state state="filtered"/></port>
      <port protocol="udp" portid="53"><state state="open|filtered"/></port>
    </ports>
    <hostscript><script id="example" output="must-not-store"/></hostscript>
  </host>
  <runstats><finished exit="success"/></runstats>
</nmaprun>
"""
CAPINFOS_CSV = b'"capture.pcapng","7","903"\r\n'


IPV4_CSV = b"""Address A,Address B,Packets,Bytes
192.0.2.10,192.0.2.20,12,4096
192.0.2.20,192.0.2.10,4,512
192.0.2.10,192.0.2.30,7,1024
"""
IPV6_CSV = b"""Address A,Address B,Packets
2001:db8::20,2001:db8::30,3
"""

ZEEK_JSONL = b"""{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.20","orig_pkts":8,"resp_pkts":10}
{"id.orig_h":"192.0.2.20","id.resp_h":"192.0.2.10","orig_pkts":4,"resp_pkts":6}
{"id.orig_h":"2001:db8::20","id.resp_h":"2001:db8::40"}
"""
OSQUERY_JSON = b"""[
    {"address":"192.0.2.10","platform":"windows","os_name":"Microsoft Windows 11 Enterprise"},
    {"address":"192.0.2.20","platform":"windows","os_name":"Microsoft Windows Server 2022"},
    {"address":"2001:db8::40","platform":"ubuntu","os_name":"Ubuntu 24.04 LTS"},
    {"address":"127.0.0.1","platform":"windows","os_name":"Microsoft Windows Server 2022"}
]"""
NMAP_TYPED = b"""<nmaprun scanner="nmap">
    <host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>
    <os><osmatch name="Example Switching OS"><osclass type="switch" accuracy="96"/></osmatch></os></host>
    <host><status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/>
    <os><osmatch name="Example Firewall OS"><osclass type="firewall" accuracy="99"/></osmatch></os></host>
    <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <os><osmatch name="Possible Firewall OS"><osclass type="firewall" accuracy="89"/></osmatch></os></host>
</nmaprun>"""


class NetworkReportTests(unittest.TestCase):
    def test_timestamp_outside_utc_range_does_not_stop_coverage(self):
        now = datetime.now(timezone.utc)
        outside_range = datetime.min.replace(tzinfo=timezone(timedelta(hours=1)))
        self.assertIsNone(coverage.valid_time(outside_range.isoformat(), now))
        self.assertEqual(coverage.valid_time(now.isoformat(), now), now)

    def test_older_source_failure_does_not_hide_newer_audit(self):
        now = datetime.now(timezone.utc)
        asset = "192.0.2.10"
        source = SimpleNamespace(id="fixture", asset=asset, name="Контрольный источник",
                                 collector_keys=(), collection_id=None)
        report = {"checked_at": now.isoformat(), "created_at": now, "complete": True}
        attempt = {"asset": asset, "source_key": source.id, "status": 503, "attempted_at": now - timedelta(minutes=1)}
        rows, _, _ = coverage.evaluate(coverage.DEFAULTS, {}, [], [source], [attempt], {asset: report}, now=now)
        self.assertEqual(rows[0]["status"], "checked")
        self.assertFalse(rows[0]["errors"][0]["active"])
        later = {**attempt, "attempted_at": now + timedelta(seconds=1)}
        rows, _, _ = coverage.evaluate(coverage.DEFAULTS, {}, [], [source], [later], {asset: report}, now=now)
        self.assertEqual(rows[0]["status"], "error")

    def test_topology_node_links_keep_the_same_address_when_nodes_disappear(self):
        observations = [
            {"source": "nmap", "summary": {"hosts": [{"addresses": [address], "ports": []}]}}
            for address in ("192.0.2.10", "192.0.2.11", "2001:db8::12")
        ]
        before = {node["address"]: node["id"] for node in build(observations)["nodes"]}
        after = {node["address"]: node["id"] for node in build(observations[1:])["nodes"]}
        self.assertEqual(after, {address: before[address] for address in ("192.0.2.11", "2001:db8::12")})
        self.assertNotIn(before["192.0.2.10"], after.values())

    def test_typed_nodes_and_zeek_counters(self):
        reports = [{"source": source, "summary": parse_report(source, data)} for source, data in (
            ("osquery", OSQUERY_JSON), ("zeek-conn", ZEEK_JSONL),
            ("nmap", NMAP_TYPED), ("wireshark-ipv4", IPV4_CSV),
        )]
        graph = build(reports)
        nodes = {node["address"]: node for node in graph["nodes"]}
        expected = {"192.0.2.1": "switch", "192.0.2.2": "firewall", "192.0.2.10": "workstation",
                    "192.0.2.20": "server", "2001:db8::40": "unknown"}
        self.assertEqual({address: nodes[address]["role"] for address in expected}, expected)
        self.assertNotIn("127.0.0.1", nodes)
        edge = next(edge for edge in graph["edges"] if (edge["a"], edge["b"]) == ("192.0.2.10", "192.0.2.20"))
        self.assertIsNone(edge["packets"])
        self.assertEqual([(row["source"], row["packets"], row["connections"]) for row in edge["observations"]],
                         [("wireshark-ipv4", 16, None), ("zeek-conn", 28, 2)])
        self.assertIsNone(graph["edges"][-1]["packets"])

        competing = [{"source": "osquery", "summary": parse_report("osquery", OSQUERY_JSON)},
                     {"source": "nmap", "summary": parse_report("nmap", NMAP_TYPED.replace(b'89"', b'99"'))}]
        node = next(node for node in build(competing)["nodes"] if node["address"] == "192.0.2.10")
        self.assertEqual((node["role"], node["role_selection"]), ("unknown", "conflict"))
        node = next(node for node in build(competing, {"192.0.2.10": "server"})["nodes"]
                    if node["address"] == "192.0.2.10")
        self.assertEqual((node["role"], node["role_selection"]), ("server", "manual"))

    def test_zeek_rejects_invalid_address_or_packet_counts(self):
        for data in (ZEEK_JSONL.replace(b'"resp_pkts":10', b'"resp_pkts":true'),
                     ZEEK_JSONL.replace(b'"resp_pkts":10', b'"orig_pkts":10'),
                     ZEEK_JSONL.replace(b'192.0.2.20', b'example.invalid')):
            with self.assertRaises(ReportError):
                parse_report("zeek-conn", data)

    def test_topology_places_children_in_the_order_of_parent_nodes(self):
        data = b"""Address A,Address B,Packets
192.0.2.1,192.0.2.2,1
192.0.2.1,192.0.2.3,1
192.0.2.1,192.0.2.4,1
192.0.2.2,192.0.2.8,1
192.0.2.3,192.0.2.7,1
"""
        graph = build([{"source": "wireshark-ipv4", "summary": parse_report("wireshark-ipv4", data)}])
        by_address = {node["address"]: node["y"] for node in graph["groups"][0]["nodes"]}
        self.assertLess(by_address["192.0.2.8"], by_address["192.0.2.7"])

    def test_zone_map_uses_longest_policy_prefix_and_keeps_cross_zone_links(self):
        reports = [{"source": source, "summary": parse_report(source, data)}
                   for source, data in (("wireshark-ipv4", IPV4_CSV), ("wireshark-ipv6", IPV6_CSV))]
        graph = build(reports)
        zones = layout_zones(graph, ["192.0.2.0/24", "192.0.2.0/28"])
        self.assertEqual([(zone["label"], zone["count"], zone["declared"]) for zone in zones["zones"]],
                         [("192.0.2.0/24", 2, True), ("192.0.2.0/28", 1, True),
                          ("2001:db8::/64", 2, False)])
        self.assertEqual(len(zones["edges"]), len(graph["edges"]))
        self.assertTrue(all(edge["path"].startswith("M ") for edge in zones["edges"]))
        self.assertIsNone(layout_zones(build([]), []))

    def test_zone_map_routes_links_around_unrelated_nodes_in_the_same_row(self):
        data = b"""Address A,Address B,Packets
192.0.2.1,192.0.2.2,1
192.0.2.1,192.0.2.20,1
"""
        summary = parse_report("wireshark-ipv4", data)
        graph = build([{"source": "wireshark-ipv4", "summary": summary}])
        zones = layout_zones(graph, ["192.0.2.0/28", "192.0.2.16/28"])
        nodes = {node["address"]: node for node in zones["nodes"]}
        self.assertEqual(nodes["192.0.2.2"]["y"], nodes["192.0.2.20"]["y"])
        adjacent, across = zones["edges"]
        self.assertNotIn(" H ", adjacent["path"])
        self.assertIn(" H ", across["path"])

    def test_conversations_make_ordered_groups_with_open_ports(self):
        summaries = [
            {"source": source, "summary": parse_report(source, data)}
            for source, data in (("wireshark-ipv6", IPV6_CSV), ("nmap", NMAP_XML), ("wireshark-ipv4", IPV4_CSV))
        ]
        graph = build(summaries)
        self.assertEqual(graph, build(reversed(summaries)))
        self.assertEqual([len(group["nodes"]) for group in graph["groups"]], [3, 2])
        self.assertEqual(graph["groups"][0]["nodes"][0]["address"], "192.0.2.10")
        self.assertEqual(graph["groups"][0]["nodes"][0]["ports"][0]["number"], 443)
        self.assertEqual(graph["edges"][0]["packets"], 16)
        self.assertEqual([node["address"] for node in graph["isolated"]], ["2001:db8::10"])
        self.assertEqual(build(summaries[1:2])["edges"], [])

    def test_conversations_require_numeric_addresses_in_the_declared_family(self):
        for source, data in (("wireshark-ipv4", IPV6_CSV),
                             ("wireshark-ipv4", IPV4_CSV.replace(b"192.0.2.10", b"test.example"))):
            with self.subTest(source=source, data=data[:32]), self.assertRaises(ReportError):
                parse_report(source, data)


    def test_nmap_reports_addresses_and_observed_open_ports(self):
        result = parse_report("nmap", NMAP_XML)
        self.assertEqual(result, {"hosts": [{
            "addresses": ["192.0.2.10", "2001:db8::10"],
            "ports": [{"protocol": "tcp", "number": 443, "service": "https", "method": "table"}],
        }], "complete": True})

    def test_nmap_reports_no_available_hosts(self):
        self.assertEqual(parse_report("nmap",
            b'<nmaprun scanner="nmap"><runstats><finished exit="success"/></runstats></nmaprun>'),
            {"hosts": [], "complete": True})

    def test_deny_external_entities_and_invalid_addresses(self):
        evil = NMAP_XML.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun SYSTEM "file:///data">')
        bad_address = NMAP_XML.replace(b"192.0.2.10", b"192.0.2.999")
        for report in (evil, bad_address, b"x" * (MAX_REPORT + 1), b""):
            with self.subTest(sample=report[:32]), self.assertRaises(ReportError):
                parse_report("nmap", report)

    def test_capinfos_drops_filename_and_supports_windows_encoding(self):
        expected = {"packets": 7, "capture_bytes": 903}
        self.assertEqual(parse_report("wireshark", CAPINFOS_CSV), expected)
        self.assertEqual(parse_report("wireshark", CAPINFOS_CSV.decode().encode("utf-16")), expected)
        for report in (b"a,5,1\nb,2,1", b"a,NaN,1", b"a,-5,1", b"a,1,3,extra"):
            with self.subTest(sample=report), self.assertRaises(ReportError):
                parse_report("wireshark", report)

    def test_streaming_capture_has_no_packet_limit(self):
        for order, magic in (("<", 0xa1b23c4d), (">", 0xa1b2c3d4)):
            header = struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 96, 1)
            record = struct.pack(order + "IIII", 100, 0, 12, 100) + b"x" * 12
            data = header + record * 1_500
            for packets, length, digest in packet_capture.summarize(io.BytesIO(data)):
                pass
            self.assertEqual((packets, length, digest.hexdigest()), (1_500, len(data), sha256(data).hexdigest()))
            incomplete = packet_capture.summarize(io.BytesIO(data + record[:18]))
            with self.assertRaises(ReportError):
                for packets, length, digest in incomplete:
                    pass
            self.assertEqual((packets, length), (1_500, len(data)))

    def test_nmap_console_help_and_local_command_allowlist(self):
        self.assertIn("127.0.0.1", nmap_diagnostics.run("nmap --help"))
        for command in ("nmap -sT -p 8080 192.0.2.10", "nmap --version --extra", "other --version"):
            with self.subTest(command=command), self.assertRaises(ReportError):
                nmap_diagnostics.run(command)
