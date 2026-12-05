import secrets
import socketserver
import tempfile
import unittest
from pathlib import Path
from threading import Thread

from pyasn1.codec.ber import decoder, encoder
from pydantic import ValidationError
from pysnmp.proto import api

from auditledger import managed_services


class InventoryAgent(socketserver.BaseRequestHandler):
    def handle(self):
        datagram, sock = self.request
        version = api.decodeMessageVersion(datagram)
        protocol = api.PROTOCOL_MODULES[version]
        message, _ = decoder.decode(datagram, asn1Spec=protocol.Message())
        request = protocol.apiMessage.get_pdu(message)
        if not isinstance(request, protocol.GetRequestPDU):
            return
        if protocol.apiMessage.get_community(message).asOctets() != self.server.community:
            return
        bindings = protocol.apiPDU.get_varbinds(request)
        oids = tuple("." + oid.prettyPrint() for oid, _ in bindings)
        self.server.requests.append((version, oids))
        response = protocol.apiMessage.get_response(message)
        pdu = protocol.apiMessage.get_pdu(response)
        if version == 0 and set(oids) & self.server.missing:
            protocol.apiPDU.set_varbinds(pdu, bindings)
            protocol.apiPDU.set_error_status(pdu, 2)
            protocol.apiPDU.set_error_index(pdu, 1)
        else:
            fields = {
                "description": protocol.OctetString("Lab inventory agent"),
                "object_id": protocol.ObjectIdentifier("1.3.6.1.4.1.32473"),
                "uptime": protocol.TimeTicks(12345),
                "name": protocol.OctetString("fixture-node"),
            }
            protocol.apiPDU.set_varbinds(pdu, [(oid, fields[managed_services.SNMP_FIELDS[key]])
                                             for (oid, _), key in zip(bindings, oids, strict=True)])
        sock.sendto(encoder.encode(response), self.client_address)


class SNMPInventoryTests(unittest.TestCase):
    def test_legacy_versions_read_fixed_oids_via_the_inventory_worker(self):
        for kind, version, missing_name in (("snmpv1", 0, True), ("snmpv2c", 1, False)):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory, \
                    socketserver.UDPServer(("127.0.0.1", 0), InventoryAgent) as agent:
                agent.community = secrets.token_hex(12).encode("ascii")
                agent.requests = []
                agent.missing = {".1.3.6.1.2.1.1.5.0"} if missing_name else set()
                secret = Path(directory) / "community"
                secret.write_bytes(agent.community + b"\r\n")
                target = managed_services.Service(kind=kind, asset="127.0.0.1", port=agent.server_address[1],
                                                  snmp_community_file=str(secret))
                worker = Thread(target=agent.serve_forever, kwargs={"poll_interval": 0.05})
                worker.start()
                attempts = []
                try:
                    result = managed_services.read("service", target, attempts=attempts)
                finally:
                    agent.shutdown()
                    worker.join()
                self.assertEqual({observed for observed, _ in agent.requests}, {version})
                self.assertCountEqual([oid for _, oids in agent.requests for oid in oids], managed_services.SNMP_FIELDS)
                self.assertEqual(result["status"], "partial" if missing_name else "complete")
                self.assertEqual(attempts, [{"endpoint": "127.0.0.1", "status": result["status"]}])
                self.assertEqual(result["facts"]["description"], "Lab inventory agent")
                self.assertEqual("name" in result["facts"], not missing_name)
                self.assertNotIn(agent.community.decode("ascii"), repr(result) + repr(attempts))

    def test_legacy_versions_require_an_explicit_community_file(self):
        for kind in ("snmpv1", "snmpv2c"):
            for path in (None, "relative.txt"):
                with self.subTest(kind=kind, path=path), self.assertRaises(ValidationError):
                    managed_services.Service(kind=kind, asset="192.0.2.10", snmp_community_file=path)
