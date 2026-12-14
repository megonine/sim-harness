"""Stage only the four pinned UPS 4.3 framework files from a supplied archive."""

import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys
import zipfile


REFERENCE = Path(__file__).with_name("reference") / "ups43_source.json"


def stage_archive(archive_path, destination, reference):
    """Validate source bytes before creating a fresh diagnostic staging directory."""
    archive_path, destination = Path(archive_path), Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("The staging destination must not already exist")
    with archive_path.open("rb") as source:
        archive_hash = hashlib.file_digest(source, "sha256").hexdigest()
    is_ipa = archive_hash == reference["ipa_sha256"]
    prefix = reference["ipa_framework_prefix"] if is_ipa else reference["package_framework_prefix"]
    contents = {}
    with zipfile.ZipFile(archive_path) as archive:
        by_name = {}
        for entry in archive.infolist():
            by_name.setdefault(entry.filename, []).append(entry)
        if not is_ipa:
            expected = {prefix + item["path"] for item in reference["files"]}
            regular_names = {entry.filename for entry in archive.infolist() if not entry.is_dir()}
            if regular_names != expected:
                raise ValueError("Package must contain only the pinned UPS 4.3 framework files")
        for item in reference["files"]:
            name = prefix + item["path"]
            matches = by_name.get(name, [])
            if len(matches) != 1:
                raise ValueError("Missing or duplicate pinned framework member: " + item["path"])
            entry = matches[0]
            if (entry.flag_bits & 1 or stat.S_ISLNK(entry.external_attr >> 16)
                    or entry.file_size != item["bytes"]):
                raise ValueError("Unexpected pinned framework member metadata: " + item["path"])
            with archive.open(entry) as source:
                data = source.read(item["bytes"] + 1)
            if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError("Pinned framework member hash mismatch: " + item["path"])
            relative = Path(item["path"])
            if relative.is_absolute() or any(part in {"..", "."} for part in relative.parts):
                raise ValueError("Invalid reference member path")
            contents[relative] = data
    destination.mkdir(parents=True)
    for relative, data in contents.items():
        output = destination / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as source:
            source.write(data)
    return {
        "operation": "prepare_ups43_framework", "source_archive_sha256": archive_hash,
        "source_kind": "pinned-ups-ipa" if is_ipa else "pinned-framework-subset",
        "framework_version": reference["bundle_version"],
        "framework_sha256": next(item["sha256"] for item in reference["files"] if item["path"] == "AkamaiBAP"),
        "validated_file_count": len(contents), "sdk_loaded": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Pinned UPS IPA or four-file framework ZIP")
    parser.add_argument("destination", type=Path, help="New AkamaiBAP.framework staging directory")
    args = parser.parse_args(argv)
    try:
        reference = json.loads(REFERENCE.read_text(encoding="utf-8"))
        report = stage_archive(args.archive, args.destination, reference)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, RuntimeError) as error:
        print("UPS 4.3 input could not be prepared: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
