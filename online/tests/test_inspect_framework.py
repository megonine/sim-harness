"""Synthetic BMB packaging fixtures; no vendor code or sensor samples."""

import contextlib
import hashlib
import io
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path

from online.inspect_framework import InspectionError, inspect_binary, inspect_framework, main


ARM64 = 0x0100000C
X86_64 = 0x01000007


def thin(platform=2, cpu=ARM64, endian="<", file_type=6, commands=None):
    if commands is None:
        commands = [struct.pack(endian + "6I", 0x32, 24, platform, 12 << 16, (26 << 16) | (4 << 8), 0)]
    payload = b"".join(commands)
    return struct.pack(endian + "8I", 0xFEEDFACF, cpu, 0, file_type, len(commands), len(payload), 0, 0) + payload


def dylib_id(name="@rpath/AkamaiBAP.framework/AkamaiBAP", name_offset=24, terminate=True):
    encoded = name.encode("utf-8") + (b"\x00" if terminate else b"")
    size = (24 + len(encoded) + 7) & ~7
    return struct.pack("<6I", 0xD, size, name_offset, 1, 1 << 16, 1 << 16) + encoded.ljust(size - 24, b"X")


def dependency(command=0xC, name="@rpath/Example.framework/Example", endian="<"):
    encoded = name.encode("utf-8") + b"\x00"
    size = (24 + len(encoded) + 7) & ~7
    return struct.pack(endian + "6I", command, size, 24, 1, 2 << 16, 1 << 16) + encoded.ljust(size - 24, b"\x00")


def rpath(name="@loader_path/Frameworks", name_offset=12, terminate=True):
    encoded = name.encode("utf-8") + (b"\x00" if terminate else b"")
    size = (12 + len(encoded) + 7) & ~7
    return struct.pack("<3I", 0x8000001C, size, name_offset) + encoded.ljust(size - 12, b"X")


def universal(binaries, endian=">", is64=False):
    entry_size = 32 if is64 else 20
    offset = 8 + len(binaries) * entry_size
    result = struct.pack(endian + "2I", 0xCAFEBABF if is64 else 0xCAFEBABE, len(binaries))
    for cpu, data in binaries:
        result += struct.pack(endian + ("2I2Q2I" if is64 else "5I"), cpu, 0, offset, len(data), 0, *([0] if is64 else []))
        offset += len(data)
    return result + b"".join(data for _, data in binaries)


class BinaryTests(unittest.TestCase):
    def test_dependency_kinds_and_order_do_not_imply_file_resolution(self):
        commands = [dependency(command) for command in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023)]
        result = inspect_binary(thin(commands=commands + [rpath(), rpath()]))[0]
        self.assertEqual([item["kind"] for item in result["dependencies"]],
                         ["required", "weak", "reexport", "lazy", "upward"])
        self.assertEqual(result["dependencies"][0], {
            "kind": "required", "name": "@rpath/Example.framework/Example",
            "current": "2.0.0", "compatibility": "1.0.0", "timestamp": 1,
        })
        self.assertEqual(result["rpaths"], ["@loader_path/Frameworks"] * 2)

    def test_32bit_big_endian_dependency_command(self):
        command = dependency(endian=">")
        binary = struct.pack(">7I", 0xFEEDFACE, 12, 0, 6, 1, len(command), 0) + command
        result = inspect_binary(binary)[0]
        self.assertEqual(result["dependencies"][0]["name"], "@rpath/Example.framework/Example")
        self.assertEqual(result["dependencies"][0]["current"], "2.0.0")

    def test_universal_dependencies_stay_bound_to_their_slice(self):
        binary = universal([
            (ARM64, thin(commands=[dependency(name="@rpath/Device")])),
            (X86_64, thin(cpu=X86_64, commands=[dependency(0x80000018, "@rpath/Simulator")])),
        ])
        device, simulator = inspect_binary(binary)
        self.assertEqual(device["dependencies"][0]["name"], "@rpath/Device")
        self.assertEqual(simulator["dependencies"][0]["kind"], "weak")
        self.assertEqual(simulator["dependencies"][0]["name"], "@rpath/Simulator")

    def test_malformed_dependency_and_rpath_strings_fail_closed(self):
        command = bytearray(dependency())
        struct.pack_into("<I", command, 8, 23)
        short = struct.pack("<2I", 0xC, 8)
        corrupt_utf8 = dependency(name="é").replace("é".encode("utf-8"), b"\xff\xfe")
        no_terminator = dependency().replace(b"\x00", b"X")
        # Preserve the header and corrupt only the string storage in this case.
        no_terminator = dependency()[:24] + no_terminator[24:]
        for malformed in (bytes(command), short, corrupt_utf8, no_terminator,
                          rpath(name_offset=11), rpath(name=""), rpath(terminate=False),
                          struct.pack("<2I", 0x8000001C, 8)):
            with self.subTest(command=malformed):
                with self.assertRaises(InspectionError):
                    inspect_binary(thin(commands=[malformed]))

    def test_absent_dependency_and_rpath_commands_are_empty_inventory(self):
        result = inspect_binary(thin())[0]
        self.assertEqual(result["dependencies"], [])
        self.assertEqual(result["rpaths"], [])

    def test_install_name_and_dylib_version_are_reported(self):
        result = inspect_binary(thin(commands=[dylib_id()]))[0]
        self.assertEqual(result["install_name"], "@rpath/AkamaiBAP.framework/AkamaiBAP")
        self.assertEqual(result["dylib_versions"], {
            "current": "1.0.0", "compatibility": "1.0.0", "timestamp": 1,
        })

    def test_malformed_and_duplicate_install_names_are_rejected(self):
        malformed = [
            dylib_id(name_offset=23),
            dylib_id(name_offset=0xFFFFFFFF),
            dylib_id(terminate=False),
            dylib_id(name=""),
            dylib_id(name="é"),
        ]
        # A valid UTF-8 non-ASCII name is allowed; corrupt only that case.
        malformed[-1] = malformed[-1].replace("é".encode("utf-8"), b"\xff\xfe")
        for command in malformed:
            with self.subTest(command=command):
                with self.assertRaises(InspectionError):
                    inspect_binary(thin(commands=[command]))
        with self.assertRaises(InspectionError):
            inspect_binary(thin(commands=[dylib_id(), dylib_id()]))
        with self.assertRaises(InspectionError):
            inspect_binary(thin(file_type=2, commands=[dylib_id()]))

    def test_arm64_device_is_not_a_simulator(self):
        result = inspect_binary(thin())[0]
        self.assertEqual(result["architecture"], "arm64")
        self.assertEqual(result["build_versions"][0]["platform"], "ios-device")
        self.assertFalse(result["ios_simulator_slice"])

    def test_explicit_simulator_platform_for_both_supported_cpus(self):
        for cpu in (ARM64, X86_64):
            with self.subTest(cpu=cpu):
                self.assertTrue(inspect_binary(thin(7, cpu))[0]["ios_simulator_slice"])

    def test_big_endian_known_64_bit_cpus_are_rejected(self):
        for cpu in (ARM64, X86_64):
            with self.assertRaises(InspectionError):
                inspect_binary(thin(7, cpu=cpu, endian=">"))

    def test_big_endian_other_cpu_is_reported_without_simulator_claim(self):
        self.assertFalse(inspect_binary(thin(7, cpu=0x01000012, endian=">"))[0]["ios_simulator_slice"])

    def test_32_bit_ios_device_headers_in_both_byte_orders(self):
        for endian in ("<", ">"):
            command = struct.pack(endian + "6I", 0x32, 24, 2, 12 << 16, 12 << 16, 0)
            binary = struct.pack(endian + "7I", 0xFEEDFACE, 12, 0, 6, 1, len(command), 0) + command
            result = inspect_binary(binary)[0]
            self.assertEqual((result["architecture"], result["bits"]), ("arm", 32))
            self.assertFalse(result["ios_simulator_slice"])

    def test_unknown_platform_and_non_dylib_are_not_accepted(self):
        for data in (thin(99), thin(7, file_type=2), thin(7, cpu=0x01000012)):
            self.assertFalse(inspect_binary(data)[0]["ios_simulator_slice"])

    def test_legacy_ios_platform_is_not_inferred_from_cpu(self):
        command = struct.pack("<4I", 0x25, 16, 12 << 16, 12 << 16)
        result = inspect_binary(thin(cpu=X86_64, commands=[command]))[0]
        self.assertFalse(result["ios_simulator_slice"])
        self.assertEqual(result["legacy_ios_versions"][0]["minimum_os"], "12.0.0")

    def test_universal_32_and_64_bit_tables_in_both_byte_orders(self):
        for endian in ("<", ">"):
            for is64 in (False, True):
                with self.subTest(endian=endian, is64=is64):
                    results = inspect_binary(universal([(ARM64, thin()), (X86_64, thin(7, X86_64))], endian, is64))
                    self.assertEqual([result["ios_simulator_slice"] for result in results], [False, True])

    def test_absent_build_version_is_unverified(self):
        self.assertFalse(inspect_binary(thin(commands=[]))[0]["ios_simulator_slice"])

    def test_truncated_and_invalid_command_structures(self):
        for data in (b"", b"not a Mach-O", thin()[:20], thin()[:-1], thin(commands=[struct.pack("<2I", 0x32, 0)])):
            with self.subTest(size=len(data)):
                with self.assertRaises(InspectionError):
                    inspect_binary(data)

    def test_command_count_and_tool_table_bounds(self):
        bad_count = bytearray(thin())
        struct.pack_into("<I", bad_count, 16, 0)
        bad_tools = bytearray(thin())
        struct.pack_into("<I", bad_tools, 52, 1)
        for data in (bad_count, bad_tools):
            with self.assertRaises(InspectionError):
                inspect_binary(data)

    def test_malformed_64_bit_commands_and_conflicting_platforms(self):
        valid_build = struct.pack("<6I", 0x32, 24, 7, 12 << 16, 12 << 16, 0)
        legacy = struct.pack("<4I", 0x25, 16, 12 << 16, 12 << 16)
        malformed = [
            thin(7, commands=[struct.pack("<7I", 0x32, 28, 7, 0, 0, 0, 0)]),
            thin(7, commands=[struct.pack("<8I", 0x32, 32, 7, 0, 0, 0, 0, 0)]),
            thin(7, commands=[struct.pack("<6I", 0x25, 24, 0, 0, 0, 0)]),
            thin(7, commands=[valid_build, valid_build]),
            thin(7, commands=[valid_build, legacy]),
            thin(7, commands=[legacy, valid_build]),
        ]
        wrong_width = bytearray(thin(7))
        struct.pack_into("<I", wrong_width, 0, 0xFEEDFACE)
        malformed.append(wrong_width)
        for data in malformed:
            with self.assertRaises(InspectionError):
                inspect_binary(data)

    def test_other_legacy_os_commands_cannot_conflict_with_simulator_platform(self):
        build = struct.pack("<6I", 0x32, 24, 7, 12 << 16, 12 << 16, 0)
        for command in (0x24, 0x2F, 0x30):
            legacy = struct.pack("<4I", command, 16, 12 << 16, 12 << 16)
            result = inspect_binary(thin(commands=[legacy]))[0]
            self.assertFalse(result["ios_simulator_slice"])
            self.assertEqual(result["legacy_other_versions"][0]["command"], command)
            for commands in ([build, legacy], [legacy, build]):
                with self.assertRaises(InspectionError):
                    inspect_binary(thin(commands=commands))

    def test_duplicate_fat_cpu_and_misaligned_offsets_are_rejected(self):
        with self.assertRaises(InspectionError):
            inspect_binary(universal([(ARM64, thin()), (ARM64, thin(7))]))
        for is64 in (False, True):
            data = bytearray(universal([(ARM64, thin())], is64=is64))
            struct.pack_into(">I", data, 32 if is64 else 24, 12)
            with self.assertRaises(InspectionError):
                inspect_binary(data)
        data = bytearray(universal([(ARM64, thin())], is64=True))
        struct.pack_into(">I", data, 36, 1)
        with self.assertRaises(InspectionError):
            inspect_binary(data)

    def test_universal_rejects_out_of_bounds_overlap_and_cpu_mismatch(self):
        valid = universal([(ARM64, thin()), (X86_64, thin(7, X86_64))])
        variants = []
        for offset, value in ((16, 0), (36, 48), (8, X86_64), (20, 0xFFFFFFFF)):
            data = bytearray(valid)
            struct.pack_into(">I", data, offset, value)
            variants.append(data)
        variants.extend((valid[:24], struct.pack(">2I", 0xCAFEBABE, 0)))
        for data in variants:
            with self.assertRaises(InspectionError):
                inspect_binary(data)


class FrameworkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.framework = Path(self.temp.name) / "AkamaiBAP.framework"
        self.framework.mkdir()
        self.metadata = {
            "CFBundleExecutable": "AkamaiBAP",
            "CFBundleIdentifier": "com.akamai.AkamaiBAP",
            "CFBundleShortVersionString": "4.3.0",
            "MinimumOSVersion": "12.0",
            "CFBundleSupportedPlatforms": ["iPhoneOS"],
        }
        self.write_plist()
        (self.framework / "AkamaiBAP").write_bytes(thin())

    def write_plist(self):
        (self.framework / "Info.plist").write_bytes(plistlib.dumps(self.metadata))

    def test_device_report_hash_and_no_writes(self):
        before = {p.name: p.read_bytes() for p in self.framework.iterdir()}
        result = inspect_framework(self.framework)
        self.assertEqual(result["bundle_version"], "4.3.0")
        self.assertEqual(result["binary_sha256"], hashlib.sha256(thin()).hexdigest())
        self.assertFalse(result["ios_simulator_slice_available"])
        self.assertFalse(result["headers_present"])
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.framework.iterdir()})

    def test_plist_claim_cannot_override_device_binary(self):
        self.metadata["CFBundleSupportedPlatforms"] = ["iPhoneSimulator"]
        self.write_plist()
        self.assertFalse(inspect_framework(self.framework)["ios_simulator_slice_available"])

    def test_bundled_modules_and_headers_reported(self):
        for name in ("Headers", "Modules"):
            (self.framework / name).mkdir()
        result = inspect_framework(self.framework)
        self.assertTrue(result["headers_present"] and result["modules_present"])

    def test_executable_must_remain_inside_bundle(self):
        for filename in ("../outside", "..", "C:\\outside", "/outside", "a/b", ""):
            with self.subTest(filename=filename):
                self.metadata["CFBundleExecutable"] = filename
                self.write_plist()
                with self.assertRaises(InspectionError):
                    inspect_framework(self.framework)

    def test_invalid_plist(self):
        (self.framework / "Info.plist").write_bytes(b"invalid")
        with self.assertRaises(InspectionError):
            inspect_framework(self.framework)

    def test_missing_binary(self):
        (self.framework / "AkamaiBAP").unlink()
        with self.assertRaises(InspectionError):
            inspect_framework(self.framework)

    def test_truncated_xml_and_nonregular_files(self):
        for malformed in (
            b'<?xml version="1.0"?><plist><dict>',
            b'<?xml version="1.0" encoding="notvalid"?><plist><dict/></plist>',
            b'<?xml version="1.0"?><plist><date>abc</date></plist>',
        ):
            (self.framework / "Info.plist").write_bytes(malformed)
            with self.assertRaises(InspectionError):
                inspect_framework(self.framework)
        self.write_plist()
        (self.framework / "AkamaiBAP").unlink()
        (self.framework / "AkamaiBAP").mkdir()
        with self.assertRaises(InspectionError):
            inspect_framework(self.framework)

    def test_symlinked_framework_inputs_are_rejected(self):
        for name in ("Info.plist", "AkamaiBAP"):
            with self.subTest(name=name):
                path = self.framework / name
                contents = path.read_bytes()
                target = Path(self.temp.name) / (name + ".external")
                target.write_bytes(contents)
                path.unlink()
                try:
                    path.symlink_to(target)
                except OSError:
                    path.write_bytes(contents)
                    self.skipTest("Creating symlinks is not permitted on this host")
                try:
                    with self.assertRaises(InspectionError):
                        inspect_framework(self.framework)
                finally:
                    path.unlink()
                    path.write_bytes(contents)

    def test_invalid_metadata_types_fail_with_inspection_error(self):
        for key, value in (("CFBundleIdentifier", b"binary"), ("CFBundleSupportedPlatforms", "iPhoneOS")):
            with self.subTest(key=key):
                original = self.metadata[key]
                self.metadata[key] = value
                self.write_plist()
                with self.assertRaises(InspectionError):
                    inspect_framework(self.framework)
                self.metadata[key] = original

    def test_cli_reports_device_and_refuses_simulator_requirement(self):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = main([str(self.framework), "--require-simulator"])
        self.assertEqual(status, 2)
        self.assertFalse(json.loads(output.getvalue())["ios_simulator_slice_available"])
        self.assertIn("No explicit iOS Simulator", errors.getvalue())

    def test_cli_accepts_vendor_simulator_fixture(self):
        (self.framework / "AkamaiBAP").write_bytes(thin(7))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.framework), "--require-simulator"]), 0)

    def test_cli_hash_verification_and_mismatch(self):
        expected = hashlib.sha256(thin()).hexdigest()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.framework), "--expected-sha256", expected]), 0)
            self.assertEqual(main([str(self.framework), "--expected-sha256", "0" * 64]), 3)
            with self.assertRaises(SystemExit):
                main([str(self.framework), "--expected-sha256", "invalid"])
            with self.assertRaises(SystemExit):
                main([str(self.framework), "--expected-sha256", ""])

    def test_cli_version_and_install_name_gates(self):
        (self.framework / "AkamaiBAP").write_bytes(thin(commands=[dylib_id()]))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.framework), "--expected-bundle-identifier", "com.akamai.AkamaiBAP",
                                   "--expected-bundle-version", "4.3.0",
                                   "--expected-install-name", "@rpath/AkamaiBAP.framework/AkamaiBAP"]), 0)
            self.assertEqual(main([str(self.framework), "--expected-bundle-identifier", "com.example.Other"]), 3)
            self.assertEqual(main([str(self.framework), "--expected-bundle-version", "4.2.0"]), 3)
            self.assertEqual(main([str(self.framework), "--expected-install-name", "@rpath/Other.framework/Other"]), 3)


if __name__ == "__main__":
    unittest.main()
