"""Inspect framework metadata without loading, patching, or executing its binary."""

import argparse
import hashlib
import json
import plistlib
import re
import struct
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

from .signature import inspect_signature


class InspectionError(ValueError):
    """The supplied framework or Mach-O structure cannot be inspected safely."""


THIN_MAGICS = {
    b"\xce\xfa\xed\xfe": ("<", False),
    b"\xcf\xfa\xed\xfe": ("<", True),
    b"\xfe\xed\xfa\xce": (">", False),
    b"\xfe\xed\xfa\xcf": (">", True),
}
FAT_MAGICS = {
    b"\xca\xfe\xba\xbe": (">", False),
    b"\xbe\xba\xfe\xca": ("<", False),
    b"\xca\xfe\xba\xbf": (">", True),
    b"\xbf\xba\xfe\xca": ("<", True),
}
ARCHITECTURES = {7: "i386", 12: "arm", 0x01000007: "x86_64", 0x0100000C: "arm64"}
PLATFORMS = {2: "ios-device", 7: "ios-simulator"}
DYLIB_LOAD_COMMANDS = {
    0xC: "required",
    0x80000018: "weak",
    0x8000001F: "reexport",
    0x20: "lazy",
    0x80000023: "upward",
}


def _read(data, offset, fmt, limit=None):
    limit = len(data) if limit is None else limit
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > limit:
        raise InspectionError("Truncated Mach-O structure")
    return struct.unpack_from(fmt, data, offset)


def _version(value):
    return f"{value >> 16}.{(value >> 8) & 255}.{value & 255}"


def _command_string(data, offset, size, name_offset, minimum, label):
    if not minimum <= name_offset < size:
        raise InspectionError(f"Invalid {label} string offset")
    start = offset + name_offset
    end = data.find(b"\x00", start, offset + size)
    if end <= start:
        raise InspectionError(f"Invalid {label} string")
    try:
        return data[start:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise InspectionError(f"{label} string is not UTF-8") from error


def _thin(data, info_plist=None):
    magic = bytes(data[:4])
    if magic not in THIN_MAGICS:
        raise InspectionError("Unsupported Mach-O slice magic")
    endian, is64 = THIN_MAGICS[magic]
    header_size = 32 if is64 else 28
    header = _read(data, 0, endian + ("8I" if is64 else "7I"))
    _, cpu, subtype, file_type, ncmds, sizeofcmds, *_ = header
    if cpu in ARCHITECTURES and is64 != bool(cpu & 0x01000000):
        raise InspectionError("Mach-O CPU type and header width disagree")
    if cpu in {0x01000007, 0x0100000C} and endian != "<":
        raise InspectionError("Unsupported byte order for this 64-bit CPU type")
    commands_end = header_size + sizeofcmds
    if commands_end > len(data) or ncmds > sizeofcmds // 8:
        raise InspectionError("Invalid Mach-O load command bounds")
    offset = header_size
    builds = []
    legacy_versions = []
    legacy_other_versions = []
    code_signature = None
    install_name = None
    dylib_versions = None
    dependencies = []
    rpaths = []
    for _ in range(ncmds):
        command, size = _read(data, offset, endian + "2I", commands_end)
        if size < 8 or size % (8 if is64 else 4) or offset + size > commands_end:
            raise InspectionError("Invalid Mach-O load command size")
        if command == 0x32:  # LC_BUILD_VERSION
            platform, minimum, sdk, tools = _read(data, offset + 8, endian + "4I", offset + size)
            if size != 24 + tools * 8:
                raise InspectionError("Invalid LC_BUILD_VERSION tool table size")
            if builds or legacy_versions or legacy_other_versions:
                raise InspectionError("Duplicate or conflicting Mach-O platform declarations")
            builds.append({
                "platform": PLATFORMS.get(platform, f"unknown-{platform}"),
                "platform_id": platform,
                "minimum_os": _version(minimum),
                "sdk": _version(sdk),
            })
        elif command in {0x24, 0x25, 0x2F, 0x30}:  # Legacy minimum-OS commands
            if size != 16 or builds or legacy_versions or legacy_other_versions:
                raise InspectionError("Invalid or conflicting legacy OS version command")
            minimum, sdk = _read(data, offset + 8, endian + "2I", offset + size)
            version = {"minimum_os": _version(minimum), "sdk": _version(sdk)}
            if command == 0x25:
                legacy_versions.append(version)
            else:
                legacy_other_versions.append({"command": command, **version})
        elif command == 0x1D:  # LC_CODE_SIGNATURE
            if size != 16 or code_signature is not None:
                raise InspectionError("Invalid or duplicate code-signature command")
            code_signature = _read(data, offset + 8, endian + "2I", offset + size)
        elif command == 0xD or command in DYLIB_LOAD_COMMANDS:
            if size < 25:
                raise InspectionError("Invalid dylib load-command size")
            if command == 0xD and (file_type != 6 or install_name is not None):
                raise InspectionError("Invalid or duplicate LC_ID_DYLIB command")
            name_offset, timestamp, current, compatibility = _read(
                data, offset + 8, endian + "4I", offset + size
            )
            name = _command_string(data, offset, size, name_offset, 24, "dylib")
            versions = {
                "current": _version(current),
                "compatibility": _version(compatibility),
                "timestamp": timestamp,
            }
            if command == 0xD:
                install_name, dylib_versions = name, versions
            else:
                dependencies.append({
                    "kind": DYLIB_LOAD_COMMANDS[command],
                    "name": name,
                    **versions,
                })
        elif command == 0x8000001C:  # LC_RPATH
            if size < 13:
                raise InspectionError("Invalid LC_RPATH command size")
            name_offset, = _read(data, offset + 8, endian + "I", offset + size)
            rpaths.append(_command_string(data, offset, size, name_offset, 12, "rpath"))
        offset += size
    if offset != commands_end:
        raise InspectionError("Mach-O command count and byte size disagree")
    architecture = ARCHITECTURES.get(cpu, f"unknown-{cpu:#x}")
    simulator = (
        file_type == 6
        and is64
        and endian == "<"
        and architecture in {"arm64", "x86_64"}
        and bool(builds)
        and all(build["platform_id"] == 7 for build in builds)
    )
    return {
        "architecture": architecture,
        "cpu_type": cpu,
        "cpu_subtype": subtype,
        "bits": 64 if is64 else 32,
        "file_type": file_type,
        "build_versions": builds,
        "legacy_ios_versions": legacy_versions,
        "legacy_other_versions": legacy_other_versions,
        "install_name": install_name,
        "dylib_versions": dylib_versions,
        "dependencies": dependencies,
        "rpaths": rpaths,
        "ios_simulator_slice": simulator,
        "embedded_signature": inspect_signature(data, *(code_signature or (None, 0)), info_plist=info_plist),
    }


def inspect_binary(data, info_plist=None):
    """Return platform evidence for thin/universal Mach-O; never execute it."""
    magic = bytes(data[:4])
    if magic in THIN_MAGICS:
        return [_thin(data, info_plist)]
    if magic not in FAT_MAGICS:
        raise InspectionError("Not a supported Mach-O binary")
    endian, is64 = FAT_MAGICS[magic]
    _, count = _read(data, 0, endian + "2I")
    entry_size = 32 if is64 else 20
    table_end = 8 + count * entry_size
    if not count or table_end > len(data):
        raise InspectionError("Invalid universal Mach-O architecture table")
    regions = []
    architectures = set()
    slices = []
    for index in range(count):
        fmt = endian + ("2I2Q2I" if is64 else "5I")
        cpu, subtype, offset, size, alignment, *reserved = _read(data, 8 + index * entry_size, fmt)
        if (cpu, subtype) in architectures:
            raise InspectionError("Universal Mach-O repeats a CPU type/subtype")
        architectures.add((cpu, subtype))
        if alignment > 63 or offset % (1 << alignment) or any(reserved):
            raise InspectionError("Invalid universal Mach-O alignment or reserved field")
        end = offset + size
        if offset < table_end or size < 28 or end > len(data):
            raise InspectionError("Universal Mach-O slice is out of bounds")
        if any(offset < previous_end and start < end for start, previous_end in regions):
            raise InspectionError("Universal Mach-O slices overlap")
        regions.append((offset, end))
        result = _thin(data[offset:end], info_plist)
        if (result["cpu_type"], result["cpu_subtype"]) != (cpu, subtype):
            raise InspectionError("Universal Mach-O CPU metadata disagrees with slice")
        slices.append(result)
    return slices


def inspect_framework(framework):
    """Read only the bundle plist and its named executable; return a JSON-ready report."""
    try:
        framework = Path(framework).resolve(strict=True)
        plist_path = framework / "Info.plist"
        if not framework.is_dir() or plist_path.is_symlink() or not plist_path.is_file():
            raise InspectionError("Framework Info.plist must be a regular, non-symlink file")
        plist_bytes = plist_path.read_bytes()
        metadata = plistlib.loads(plist_bytes)
    except (OSError, RuntimeError, ValueError, LookupError, AttributeError, TypeError, OverflowError, ExpatError, plistlib.InvalidFileException) as error:
        raise InspectionError("Cannot read a valid framework Info.plist") from error
    if not isinstance(metadata, dict):
        raise InspectionError("Framework Info.plist must be a dictionary")
    for key in ("CFBundleIdentifier", "CFBundleShortVersionString", "MinimumOSVersion"):
        if key in metadata and not isinstance(metadata[key], str):
            raise InspectionError(f"{key} must be a string")
    platforms = metadata.get("CFBundleSupportedPlatforms", [])
    if not isinstance(platforms, list) or not all(isinstance(item, str) for item in platforms):
        raise InspectionError("CFBundleSupportedPlatforms must be an array of strings")
    executable = metadata.get("CFBundleExecutable")
    if not isinstance(executable, str) or not executable or executable in {".", ".."} or any(
        character in executable for character in "/\\:\x00"
    ):
        raise InspectionError("CFBundleExecutable must be a filename inside the framework")
    try:
        binary_path = framework / executable
        if binary_path.is_symlink() or not binary_path.is_file():
            raise InspectionError("Framework executable must be a regular, non-symlink file")
        binary_path = binary_path.resolve(strict=True)
        if binary_path.parent != framework:
            raise InspectionError("Framework executable resolves outside its bundle")
        data = binary_path.read_bytes()
    except (OSError, RuntimeError) as error:
        raise InspectionError("Cannot read the framework executable") from error
    slices = inspect_binary(data, plist_bytes)
    return {
        "bundle_identifier": metadata.get("CFBundleIdentifier"),
        "bundle_version": metadata.get("CFBundleShortVersionString"),
        "minimum_os_plist": metadata.get("MinimumOSVersion"),
        "supported_platforms_plist": platforms,
        "executable": executable,
        "binary_bytes": len(data),
        "binary_sha256": hashlib.sha256(data).hexdigest(),
        "headers_present": (framework / "Headers").is_dir(),
        "modules_present": (framework / "Modules").is_dir(),
        "privacy_manifest_present": (framework / "PrivacyInfo.xcprivacy").is_file(),
        "slices": slices,
        "ios_simulator_slice_available": any(item["ios_simulator_slice"] for item in slices),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("framework", type=Path, help="Local .framework directory")
    parser.add_argument("--require-simulator", action="store_true", help="Exit 2 without an explicit iOS Simulator dylib slice")
    parser.add_argument("--expected-sha256", help="Previously recorded executable SHA-256; mismatch exits 3")
    parser.add_argument("--expected-bundle-identifier", help="Expected CFBundleIdentifier; mismatch exits 3")
    parser.add_argument("--expected-bundle-version", help="Expected CFBundleShortVersionString; mismatch exits 3")
    parser.add_argument("--expected-install-name", help="Expected LC_ID_DYLIB install name in every slice; mismatch exits 3")
    args = parser.parse_args(argv)
    if args.expected_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.expected_sha256):
        parser.error("--expected-sha256 must contain exactly 64 hexadecimal characters")
    try:
        report = inspect_framework(args.framework)
    except InspectionError as error:
        print(f"Inspection failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.expected_sha256 is not None and report["binary_sha256"] != args.expected_sha256.lower():
        print("Executable SHA-256 does not match the supplied expected hash.", file=sys.stderr)
        return 3
    if args.expected_bundle_identifier is not None and report["bundle_identifier"] != args.expected_bundle_identifier:
        print("Bundle identifier does not match the supplied expected identifier.", file=sys.stderr)
        return 3
    if args.expected_bundle_version is not None and report["bundle_version"] != args.expected_bundle_version:
        print("Bundle version does not match the supplied expected version.", file=sys.stderr)
        return 3
    if args.expected_install_name is not None and not all(
        item["install_name"] == args.expected_install_name for item in report["slices"]
    ):
        print("Mach-O install name does not match the supplied expected name.", file=sys.stderr)
        return 3
    if args.require_simulator and not report["ios_simulator_slice_available"]:
        print("No explicit iOS Simulator dylib slice is available.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
