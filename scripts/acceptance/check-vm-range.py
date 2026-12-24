"""Проверяет сохранённые материалы приёмки диапазона ВМ, не обращаясь к тестовым узлам."""

import argparse
from hashlib import file_digest
from ipaddress import ip_address
import json
from os import fstat
from pathlib import Path


AGE_HEADER = b"age-encryption.org/v1\n"


def failures(report, expected, directory):
    if not isinstance(report, dict):
        return ["Result is not a JSON object"]
    errors = []
    exit_code = report.get("exit_code")
    if report.get("operation_status") != "completed" or type(exit_code) is not int or exit_code != 0:
        errors.append("The range run did not complete successfully")

    coverage = report.get("coverage")
    for field in ("scheduled", "checked", "discovered", "received"):
        count = coverage.get(field) if isinstance(coverage, dict) else None
        if type(count) is not int or count != len(expected):
            errors.append(f"{field}: expected {len(expected)}, found {count}")

    targets = report.get("targets")
    if not isinstance(targets, dict) or set(targets) != expected:
        errors.append("Saved targets do not match the requested test addresses")
    for address in sorted(expected):
        outcome = targets.get(address) if isinstance(targets, dict) else None
        if not isinstance(outcome, dict) or outcome.get("snapshot") is not True or outcome.get("status") != "complete":
            errors.append(f"{address}: no complete inventory snapshot")

    exports = report.get("exports")
    for format_name in ("pdf", "xml", "html"):
        name = f"range.{format_name}.age"
        saved = exports.get(format_name) if isinstance(exports, dict) else None
        if not isinstance(saved, dict) or saved.get("name") != name:
            errors.append(f"{format_name}: no recorded encrypted export")
            continue
        try:
            with (directory / name).open("rb") as stream:
                size = fstat(stream.fileno()).st_size
                if size <= len(AGE_HEADER) or stream.read(len(AGE_HEADER)) != AGE_HEADER:
                    errors.append(f"{format_name}: invalid age archive header")
                    continue
                stream.seek(0)
                digest = file_digest(stream, "sha256").hexdigest()
        except OSError:
            errors.append(f"{format_name}: archive is unreadable")
            continue
        if digest != saved.get("sha256") or size != saved.get("bytes"):
            errors.append(f"{format_name}: archive differs from the recorded export")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("addresses", nargs="+", type=ip_address)
    args = parser.parse_args()
    expected = {str(address) for address in args.addresses}
    if len(expected) != len(args.addresses):
        parser.error("Provide each expected address once")
    try:
        report = json.loads(args.report.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        parser.error(f"Could not read the acceptance result: {exc}")
    errors = failures(report, expected, args.report.parent)
    for error in errors:
        print(f"FAIL: {error}")
    if not errors:
        print(f"PASS: complete snapshots for {len(expected)} addresses and three matching ciphertext hashes")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
