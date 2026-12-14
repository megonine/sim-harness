"""Only a pinned UPS IPA or exact framework subset can become staged input."""

import hashlib
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile

from online.prepare_ups43 import stage_archive


class PrepareUPS43Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "input.zip"
        self.destination = self.root / "AkamaiBAP.framework"
        self.content = {"AkamaiBAP": b"synthetic pinned binary", "Info.plist": b"synthetic plist"}
        self.reference = {
            "ipa_sha256": "0" * 64,
            "ipa_framework_prefix": "Payload/UPS.app/Frameworks/AkamaiBAP.framework/",
            "package_framework_prefix": "AkamaiBAP.framework/",
            "bundle_version": "4.3.0",
            "files": [{"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                      for name, data in self.content.items()],
        }

    def write_package(self, prefix=None, entries=None):
        prefix = prefix or self.reference["package_framework_prefix"]
        with zipfile.ZipFile(self.archive, "w") as archive:
            for name, data in (entries or self.content).items():
                archive.writestr(prefix + name, data)

    def test_matching_subset_stages_only_exact_members_without_loading_sdk(self):
        self.write_package()
        result = stage_archive(self.archive, self.destination, self.reference)
        self.assertEqual(result["source_kind"], "pinned-framework-subset")
        self.assertEqual(result["validated_file_count"], 2)
        self.assertFalse(result["sdk_loaded"])
        self.assertEqual((self.destination / "AkamaiBAP").read_bytes(), self.content["AkamaiBAP"])

    def test_wrong_binary_hash_does_not_create_destination(self):
        self.write_package(entries={**self.content, "AkamaiBAP": b"X" * len(self.content["AkamaiBAP"])})
        with self.assertRaises(ValueError):
            stage_archive(self.archive, self.destination, self.reference)
        self.assertFalse(self.destination.exists())

    def test_extra_or_path_traversal_members_are_not_extracted(self):
        self.write_package(entries={**self.content, "../../unwanted.txt": b"not allowed"})
        with self.assertRaises(ValueError):
            stage_archive(self.archive, self.destination, self.reference)
        self.assertFalse(self.destination.exists())
        self.assertFalse((self.root / "unwanted.txt").exists())

    def test_duplicate_exact_member_is_rejected(self):
        self.write_package()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.archive, "a") as archive:
                archive.writestr("AkamaiBAP.framework/AkamaiBAP", self.content["AkamaiBAP"])
        with self.assertRaises(ValueError):
            stage_archive(self.archive, self.destination, self.reference)
        self.assertFalse(self.destination.exists())

    def test_existing_destination_cannot_be_overwritten(self):
        self.write_package()
        self.destination.mkdir()
        (self.destination / "keep.txt").write_text("user file")
        with self.assertRaises(ValueError):
            stage_archive(self.archive, self.destination, self.reference)
        self.assertEqual((self.destination / "keep.txt").read_text(), "user file")

    def test_pinned_ipa_accepts_original_prefix_and_ignores_other_app_resources(self):
        self.write_package(prefix=self.reference["ipa_framework_prefix"])
        with zipfile.ZipFile(self.archive, "a") as archive:
            archive.writestr("Payload/UPS.app/unrelated.txt", b"not extracted")
        self.reference["ipa_sha256"] = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        result = stage_archive(self.archive, self.destination, self.reference)
        self.assertEqual(result["source_kind"], "pinned-ups-ipa")
        self.assertEqual(sorted(path.name for path in self.destination.iterdir()), ["AkamaiBAP", "Info.plist"])
