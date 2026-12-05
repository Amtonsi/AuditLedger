import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import Future
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from auditledger import catalog, cve_baseline
from auditledger.model import sha256
from auditledger.sources import bda, bdu, cve, nvd
from auditledger.sources.archives import zip_entries
from auditledger.sources.base import CatalogError


BDU_SYNTHETIC = b"""<?xml version="1.0" encoding="utf-8"?>
<vulnerabilities count="1">
  <vul><identifier>BDU:2099-00001</identifier><name>Synthetic test only</name>
    <vulnerable_software><soft><name>Mock</name><vendor>Example</vendor>
    <version>1</version></soft></vulnerable_software>
    <cvss><vector score="1">illustrative</vector></cvss>
    <identifiers><identifier type="CVE">CVE-2099-0001</identifier></identifiers>
  </vul>
</vulnerabilities>"""


class SourceTests(unittest.TestCase):
    def test_cve_normalization_resumes_after_process_pool_failure(self):
        members = [(str(index), str(index).encode(), str(index)) for index in range(10_001)]
        archive = Mock(read=lambda key: key)

        def normalize(batch):
            return [identifier for _, identifier, _ in batch]

        for failure in ("submit", "result"):
            with (
                self.subTest(failure=failure),
                patch.dict(os.environ, {"AUDIT_CVE_IMPORT_WORKERS": "2"}),
                patch.object(sys.modules["__main__"], "__file__", __file__, create=True),
                patch.object(cve_baseline, "ProcessPoolExecutor") as pool,
                patch.object(cve_baseline, "normalize_batch", normalize),
                self.assertLogs(cve_baseline.LOG, level="WARNING"),
            ):
                def submit(function, batch):
                    if batch[0][1] == "400" and failure == "submit":
                        raise BrokenProcessPool("simulated worker failure")
                    future = Future()
                    if batch[0][1] == "400":
                        future.set_exception(BrokenProcessPool("simulated worker failure"))
                    else:
                        future.set_result(function(batch))
                    return future

                pool.return_value.__enter__.return_value.submit.side_effect = submit
                batches = cve_baseline.processed_batches(archive, members)
                observed = [identifier for _, facts in batches for identifier in facts]
                self.assertEqual(observed, [identifier for _, _, identifier in members])

    def test_windows_bdu_download_resumes_interrupted_response(self):
        def transfer(args, **options):
            target = Path(args[args.index("--output") + 1])
            if "--continue-at" not in args:
                target.write_bytes(b"start")
                return subprocess.CompletedProcess(args, 56, stdout=b"200")
            self.assertEqual(target.read_bytes(), b"start")
            with target.open("ab") as stream:
                stream.write(b"end")
            return subprocess.CompletedProcess(args, 0, stdout=b"206")

        with patch.object(catalog.subprocess, "run", side_effect=transfer) as run, patch.object(catalog.time, "sleep"):
            self.assertEqual(catalog.windows_fstec_document(Path("curl.exe"), bdu.URL, resumable=True), b"startend")
            self.assertEqual(run.call_count, 2)

    def test_windows_bda_download_retries_connection_reset_from_start(self):
        def transfer(args, **options):
            self.assertNotIn("--continue-at", args)
            self.assertIn("--compressed", args)
            target = Path(args[args.index("--output") + 1])
            if not target.exists():
                target.write_bytes(b"interrupted response")
                return subprocess.CompletedProcess(args, 56, stdout=b"200")
            target.write_bytes(b"complete")
            return subprocess.CompletedProcess(args, 0, stdout=b"200")

        with patch.object(catalog.subprocess, "run", side_effect=transfer) as run, patch.object(catalog.time, "sleep"):
            self.assertEqual(catalog.windows_fstec_document(Path("curl.exe"), bda.software_url(1)), b"complete")
            self.assertEqual(run.call_count, 2)

    def test_bda_discovers_only_cards_from_the_official_category(self):
        card = bda.CARDS["c010.html"]
        path = urlsplit(card).path
        data = (
            f'<a href="{path}">Карточка</a><a href="{card}">Дубликат</a>'
            f'<a href="https://example.invalid{path}">Другой сайт</a>'
            f'<a href="{bda.CARDS["w002.html"]}">Другая категория</a>'
        ).encode()
        discovered = bda.index_cards(data, "vulnerabilities-settings")
        self.assertEqual(list(discovered.values()), [card])
        with self.assertRaises(CatalogError):
            bda.index_cards(data, "unknown-category")

    def test_cve_download_verifies_official_baseline_and_preserves_prior_archive(self):
        body = io.BytesIO()
        with ZipFile(body, "w") as archive:
            archive.writestr("cves/CVE-2099-0001.json", "{}")
        raw = body.getvalue()
        name = "2099-01-01_all_CVEs_at_midnight.zip.zip"
        tag = "cve_2099-01-01_0100Z"
        url = f"{cve.RELEASE_FILES}{tag}/{name}"
        checksum = sha256(raw)
        release = {"tag_name": tag, "assets": [
            {"name": name, "size": len(raw), "digest": f"sha256:{checksum}", "browser_download_url": url}
        ]}
        asset = cve.select_baseline([release])
        self.assertEqual(asset["sha256"], checksum)
        self.assertEqual(asset["url"], url)
        with self.assertRaises(CatalogError):
            cve.select_baseline([{**release, "draft": True}])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cve-baseline.zip"
            path.write_bytes(b"prior")
            redirects = {
                "safe": "https://release-assets.githubusercontent.com/valid",
                "foreign": "https://example.invalid/file",
                "ranged": "https://release-assets.githubusercontent.com/valid",
            }
            requests = []

            def transport(request):
                if str(request.url) == url:
                    return httpx.Response(302, headers={"Location": redirects[mode]})
                self.assertEqual(str(request.url), redirects["safe"])
                if mode == "ranged":
                    start, end = map(int, request.headers["Range"].removeprefix("bytes=").split("-"))
                    requests.append(start)
                    return httpx.Response(206, headers={"Content-Range": f"bytes {start}-{end}/{len(raw)}"},
                                          stream=httpx.ByteStream(raw[start:end + 1]))
                return httpx.Response(200, stream=httpx.ByteStream(downloaded))

            with httpx.Client(transport=httpx.MockTransport(transport)) as client:
                mode, downloaded = "foreign", raw
                with self.assertRaises(CatalogError):
                    cve.download_baseline(client, asset, path)
                mode, downloaded = "safe", b"x" * len(raw)
                with self.assertRaises(CatalogError):
                    cve.download_baseline(client, asset, path)
                self.assertEqual(path.read_bytes(), b"prior")
                self.assertEqual({item.name for item in Path(directory).iterdir()}, {path.name, ".cve-download.lock"})
                downloaded = raw
                cve.download_baseline(client, asset, path)
                self.assertEqual(path.read_bytes(), raw)
                path.write_bytes(b"prior")
                mode = "ranged"
                chunks = path.with_name(f".cve-{asset['sha256']}.chunks")
                chunks.mkdir()
                (chunks / "32").write_bytes(raw[32:64])
                with patch.object(cve, "RANGE_BYTES", 32):
                    cve.download_baseline(client, asset, path)
                self.assertEqual(path.read_bytes(), raw)
                self.assertNotIn(32, requests)

    def test_bda_industrial_json_checks_pagination_and_preserves_references(self):
        def make_page(number, total=2):
            row = {"id": f"aaaaaaaa-aaaa-aaaa-aaaa-00000000000{number}",
                   "code": f"BDA:2099-00{number}", "title": "Синтетическая карточка",
                   "source_links": "CVE-2099-0001 и BDU:2099-00001"}
            return json.dumps({"current_page": number, "per_page": 1, "last_page": total,
                               "total": total, "data": [row]}).encode()

        pages = {bda.software_url(number): make_page(number) for number in (1, 2)}
        documents = list(bda.software_documents(pages.__getitem__, 2))
        self.assertEqual([name for name, _, _ in documents], ["software-page-0001.json", "software-page-0002.json"])
        item = next(bda.parse(documents[1][2], documents[1][1]))
        self.assertEqual(item.external_id, "BDA:2099-002")
        self.assertEqual(item.kind, bda.SOFTWARE_KIND)
        self.assertEqual({ref["to"] for ref in item.data["relationships"]}, {"CVE-2099-0001", "BDU:2099-00001"})
        pages[bda.software_url(2)] = make_page(2, total=3)
        with self.assertRaisesRegex(CatalogError, "изменилось"):
            list(bda.software_documents(pages.__getitem__, 2))
        pages[bda.software_url(2)] = make_page(2).replace(b"BDA:2099-002", b"BDA:2099-001")
        with self.assertRaisesRegex(CatalogError, "нескольких страницах"):
            list(bda.software_documents(pages.__getitem__, 2))

    def test_bdu_xml_and_archive_different_filename(self):
        self.assertEqual(next(bdu.parse(BDU_SYNTHETIC)).external_id, "BDU:2099-00001")
        stream = io.BytesIO()
        with ZipFile(stream, "w") as archive:
            archive.writestr("export/", "")
            archive.writestr("export/renamed.xml", BDU_SYNTHETIC)
        document = list(bdu.parse(stream.getvalue()))[0].data
        self.assertEqual(document["title"], "Synthetic test only")
        self.assertEqual(list(catalog.official_documents("bdu", lambda _: stream.getvalue())),
                         [("bdu.zip", bdu.URL, stream.getvalue())])
        corrupted = stream.getvalue().replace(b"Synthetic test only", b"Synthetic test foxy")
        with self.assertRaises(CatalogError):
            list(catalog.official_documents("bdu", lambda _: corrupted))

    def test_bdu_imports_a_large_official_card_shape(self):
        products = b"<version>1.2</version>" * 61_000
        data = BDU_SYNTHETIC.replace(b"</vul>", b"<versions>" + products + b"</versions></vul>")
        result, = bdu.parse(data)
        field = next(field for field in result.data["fields"] if field["name"] == "versions")
        self.assertEqual(len(field["children"]), 61_000)

    def test_bdu_xxe_declared_count_and_corruption(self):
        dtd = b'<!DOCTYPE vulnerabilities [<!ENTITY test SYSTEM "file:///nonexistent.txt">]>'
        with self.assertRaises(CatalogError):
            list(bdu.parse(dtd + BDU_SYNTHETIC.split(b"?>")[1]))
        with self.assertRaises(CatalogError):
            list(bdu.parse(BDU_SYNTHETIC.replace(b'count="1"', b'count="2"')))
        with self.assertRaises(CatalogError):
            list(bdu.parse(b"PK\x03\x04broken archive"))

    def test_bdu_links_use_typed_cve_identifiers_only(self):
        payload = b"""<vulnerabilities count="1"><vul><identifier>BDU:2099-00001</identifier>
        <name>Test record</name><description>CVE-2099-0002</description>
        <identifiers><identifier type="CVE" link="https://example.org/CVE-2099-0003">CVE-2099-0001</identifier>
        <identifier type="Other">CVE-2099-0004</identifier><identifier type="CVE">see CVE-2099-0005</identifier>
        </identifiers></vul></vulnerabilities>"""
        record = next(bdu.parse(payload)).data
        self.assertEqual(record["cve_ids"], ["CVE-2099-0001"])
        self.assertEqual(bdu.recorded_cves(record), ["CVE-2099-0001"])

    def test_archive_path_and_expansion_limit(self):
        for bad in ("../escape", "/abs.txt", "C:/abs.txt", r"a\b", "a/./b"):
            stream = io.BytesIO()
            with ZipFile(stream, "w") as archive:
                archive.writestr(bad.replace("\\", "/"), "test")
            data = stream.getvalue()
            if "\\" in bad:
                data = data.replace(b"a/b", bad.encode("ascii"))
            with self.subTest(bad=bad), ZipFile(io.BytesIO(data)) as archive:
                with self.assertRaises(CatalogError):
                    zip_entries(archive, max_bytes=100, max_entries=10)
        stream = io.BytesIO()
        with ZipFile(stream, "w") as archive:
            archive.writestr("large", "0" * 1000)
        with ZipFile(stream) as archive, self.assertRaises(CatalogError):
            zip_entries(archive, max_bytes=100, max_entries=10)

    def test_schema_drift(self):
        with self.assertRaisesRegex(CatalogError, "dataVersion"):
            list(cve.parse(b'{"dataType":"CVE_RECORD","dataVersion":"99.0"}'))
        with self.assertRaisesRegex(CatalogError, "schema validation"):
            list(cve.parse(b'{"dataType":"CVE_RECORD","dataVersion":"5.1"}'))
        with self.assertRaisesRegex(CatalogError, "structure"):
            list(bda.parse(b"<html>Changed layout</html>", next(iter(bda.CARDS.values()))))
        with self.assertRaisesRegex(CatalogError, "pagination"):
            list(nvd.parse("nvd-cve", b'{"version":"2.0","vulnerabilities":[],"startIndex":1,'
                                    b'"resultsPerPage":1,"totalResults":500}'))

    def test_nvd_rejects_numbers_the_catalog_cannot_store(self):
        page = (
            b'{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,'
            b'"vulnerabilities":[{"cve":{"id":"CVE-2099-0001",'
            b'"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":%s}}]}}}]}'
        )
        invalid_scores = [b"1e999", b"-1e999"]
        if limit := sys.get_int_max_str_digits():
            invalid_scores.append(b"9" * (limit + 1))
        for score in invalid_scores:
            with self.subTest(score=score[:16]), self.assertRaises(CatalogError):
                list(nvd.parse("nvd-cve", page % score))
        record, = nvd.parse("nvd-cve", page % b"3.2e0")
        self.assertEqual(record.data["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"], 3.2)

    def test_nvd_pages_and_restart_from_first_page(self):
        offsets = []

        def get(url):
            offset = int(parse_qs(urlsplit(url).query)["startIndex"][0])
            offsets.append(offset)
            return json.dumps({"version": "2.0", "vulnerabilities": [{"cve": {"id": "CVE-2099-0001"}}],
                               "startIndex": offset, "resultsPerPage": 1, "totalResults": 2}).encode()

        def fail_second(url):
            if "startIndex=1" in url:
                raise CatalogError("simulated interrupted download")
            return get(url)

        with self.assertRaisesRegex(CatalogError, "interrupted"):
            list(nvd.documents("nvd-cve", fail_second, pages=3, size=1, pace=lambda: None))
        self.assertEqual(offsets, [0])
        docs = list(nvd.documents("nvd-cve", get, pages=3, size=1, pace=lambda: None))
        self.assertEqual(offsets, [0, 0, 1])
        self.assertEqual([d[0] for d in docs], ["page-000000000.json", "page-000000001.json"])

    def test_bda_example_is_distinct_identity(self):
        page = """<article><h1>Синтетическая карточка</h1><h2>BDA:W999</h2>
        <content>Учебные данные</content><table>
        <tr><td>Типы ошибок</td><td><a href="https://cwe.mitre.org/">CWE-0284</a></td></tr>
        <tr><td>Примеры записей уязвимостей в БДУ</td><td>
        <a href="https://bdu.fstec.ru/vul/2099-00001">BDU:2099-00001</a></td></tr></table></article>"""
        result = list(bda.parse(page.encode(), bda.CARDS["w002.html"]))[0]
        self.assertEqual(result.external_id, "BDA:W999")
        self.assertEqual(result.data["relationships"][1]["type"], "example_of")
        self.assertEqual(result.data["relationships"][1]["from"], "BDU:2099-00001")
        self.assertEqual(result.data["relationships"][1]["to"], "BDA:W999")

    def test_transport_retry_and_permanent_error(self):
        attempts = iter([429, 503, 200])

        def handler(request):
            return httpx.Response(next(attempts), headers={"Retry-After": "3"}, content=b"ok")

        with httpx.Client(transport=httpx.MockTransport(handler)) as client, patch("time.sleep") as sleep:
            self.assertEqual(catalog.retrieve(client, "https://example.test"), b"ok")
            self.assertEqual(sleep.call_count, 2)
            self.assertGreaterEqual(sleep.call_args_list[0].args[0], 3)
        permanent = httpx.MockTransport(lambda _: httpx.Response(401))
        with httpx.Client(transport=permanent) as client, patch("time.sleep") as sleep:
            with self.assertRaisesRegex(CatalogError, "401"):
                catalog.retrieve(client, "https://example.test")
            sleep.assert_not_called()
        timeout = httpx.MockTransport(lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("timed out")))
        with httpx.Client(transport=timeout) as client, patch("time.sleep") as sleep:
            with self.assertRaisesRegex(CatalogError, "ReadTimeout"):
                catalog.retrieve(client, "https://example.test")
            self.assertEqual(sleep.call_count, 2)

    def test_package_rejects_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(CatalogError):
                catalog.write_package(Path(directory) / "archive.zip", "bdu", "selection", [
                    ("z.xml", bdu.URL, BDU_SYNTHETIC), ("Z.xml", bdu.URL, BDU_SYNTHETIC),
                ])

    def test_signatures_require_trust_and_detect_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, modified = root / "original.zip", root / "modified.zip"
            private = root / "signing.pem"
            key = Ed25519PrivateKey.generate()
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            fingerprint = sha256(key.public_key().public_bytes_raw())
            (root / f"{fingerprint}.pem").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
            settings = {"AUDIT_PACKAGE_SIGNING_KEY": str(private), "AUDIT_PACKAGE_TRUST_DIR": str(root),
                        "AUDIT_REQUIRE_SIGNED_PACKAGES": "1"}
            with patch.dict(os.environ, settings):
                catalog.write_package(original, "bdu", "selection", [("test.xml", bdu.URL, BDU_SYNTHETIC)])
                with ZipFile(original) as archive:
                    _, signer = catalog.read_manifest(archive, zip_entries(archive, max_bytes=8000, max_entries=5))
                    self.assertEqual(signer, fingerprint)
                    with ZipFile(modified, "w") as replacement:
                        for name in archive.namelist():
                            body = archive.read(name)
                            if name == "manifest.json":
                                body = body.replace(b'"selection"', b'"complete"')
                            replacement.writestr(name, body)
                with ZipFile(modified) as archive, self.assertRaisesRegex(CatalogError, "signature"):
                    catalog.read_manifest(archive, zip_entries(archive, max_bytes=8000, max_entries=5))

    @unittest.skipUnless(os.getenv("AUDIT_REAL_SOURCE_SAMPLES"), "real source sample directory is optional")
    def test_primary_samples(self):
        base = Path(os.environ["AUDIT_REAL_SOURCE_SAMPLES"])
        self.assertEqual(next(cve.parse((base / "cve-record.json").read_bytes())).external_id, "CVE-1999-0001")
        for name, url in bda.CARDS.items():
            record = next(bda.parse((base / ("bda-" + name)).read_bytes(), url))
            self.assertEqual(record.external_id, "BDA:" + name.split(".")[0].upper())
            self.assertTrue(record.data["relationships"])
        for source, (endpoint, *_) in nvd.FEEDS.items():
            self.assertEqual(len(list(nvd.parse(source, (base / f"nvd-{endpoint}.json").read_bytes()))), 1)
        selection = base / "bdu-selection.xml"
        if selection.exists():
            self.assertEqual(len(list(bdu.parse(selection.read_bytes()))), 10)


if __name__ == "__main__":
    unittest.main()
