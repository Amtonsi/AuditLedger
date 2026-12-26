# /// script
# requires-python = ">=3.13"
# dependencies = ["pefile==2024.8.26"]
# ///
"""Read build metadata offline without running the Windows agent.

Check for the known Windows Runtime regression in both import directories.
This limited check cannot prove compatibility with every Windows 7 system.
https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path


NEWER_DLLS = {"api-ms-win-core-winrt-error-l1-1-0.dll", "api-ms-win-core-winrt-l1-1-0.dll", "combase.dll"}
NEWER_FUNCTIONS = {b"RoOriginateError", b"RoOriginateErrorW", b"RoGetActivationFactory",
                   b"CoIncrementMTAUsage", b"CoDecrementMTAUsage"}


def check_compatibility(image):
    header = image.OPTIONAL_HEADER
    version = header.MajorSubsystemVersion, header.MinorSubsystemVersion
    if image.FILE_HEADER.Machine != 0x8664 or header.Magic != 0x20B:
        raise ValueError("Expected an x64 PE32+ build.")
    if version > (6, 1):
        raise ValueError("The subsystem version exceeds 6.1.")
    regular = getattr(image, "DIRECTORY_ENTRY_IMPORT", ())
    delayed = getattr(image, "DIRECTORY_ENTRY_DELAY_IMPORT", ())
    if not regular:
        raise ValueError("Expected the agent's static imports.")
    if len(header.DATA_DIRECTORY) > 13 and header.DATA_DIRECTORY[13].VirtualAddress and not delayed:
        raise ValueError("Could not read the declared delay imports.")
    functions = 0
    for entry in [*regular, *delayed]:
        if not entry.dll or not entry.imports:
            raise ValueError("Incomplete import table.")
        if entry.dll.decode("ascii").lower() in NEWER_DLLS:
            raise ValueError("Unexpected Windows Runtime library.")
        for function in entry.imports:
            if function.name in NEWER_FUNCTIONS:
                raise ValueError("Unexpected Windows Runtime import.")
            functions += 1
    return dict(machine="x64", subsystem=".".join(map(str, version)),
                regular=len(regular), delayed=len(delayed), functions=functions)


def main():
    import pefile

    parser = ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    try:
        data = args.executable.read_bytes()
        with pefile.PE(data=data, fast_load=True) as image:
            image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[key] for key in (
                "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT")])
            results = check_compatibility(image)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"PE check failed. {error}\n")
    print(json.dumps(dict(results, sha256=sha256(data).hexdigest()), sort_keys=True))


if __name__ == "__main__":
    main()
