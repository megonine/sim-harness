"""Check the pinned 4.3.0 input and Apple build tools without loading the SDK."""

import argparse
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from .inspect_framework import InspectionError, inspect_framework


REFERENCE = Path(__file__).with_name("reference") / "ups_akamaibap_4.3.0.json"
TARGETS = {"simulator": ("iphonesimulator", 7), "device": ("iphoneos", 2)}


def apple_toolchain(target):
    """Probe developer tools only; never launch the inspected framework or app."""
    sdk = TARGETS[target][0]
    xcrun = shutil.which("xcrun")
    result = {"host": platform.system(), "sdk": sdk, "available": False}
    if result["host"] != "Darwin" or not xcrun:
        return {**result, "reason": "apple_developer_tools_unavailable"}
    try:
        for arguments in (["--show-sdk-path"], ["--find", "clang"]):
            probe = subprocess.run(
                [xcrun, "--sdk", sdk, *arguments],
                capture_output=True, text=True, timeout=15, check=False,
            )
            value = probe.stdout.strip()
            if probe.returncode != 0 or not value or not Path(value).exists():
                return {**result, "reason": "apple_sdk_or_compiler_unavailable"}
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return {**result, "reason": "apple_tool_probe_failed"}
    return {**result, "available": True, "reason": None}


def evaluate(actual, reference, target, toolchain):
    """Keep artifact identity, platform declaration and host readiness independent."""
    expected = {key: reference[key] for key in (
        "binary_sha256", "bundle_identifier", "bundle_version", "executable"
    )}
    checks = {key: actual.get(key) == value for key, value in expected.items()}
    expected_names = {item["install_name"] for item in reference["slices"]}
    checks["install_name"] = bool(actual["slices"]) and all(
        item.get("install_name") in expected_names for item in actual["slices"]
    )
    target_id = TARGETS[target][1]
    compatible_slices = [
        item for item in actual["slices"]
        if item["file_type"] == 6 and item["architecture"] in (
            {"arm64", "x86_64"} if target == "simulator" else {"arm64"}
        ) and item["build_versions"] and all(
            build["platform_id"] == target_id for build in item["build_versions"]
        )
    ]
    blockers = ["identity_mismatch:" + key for key, ok in checks.items() if not ok]
    if not compatible_slices:
        blockers.append("no_declared_" + target + "_slice")
    if not toolchain["available"]:
        blockers.append(toolchain["reason"])
    return {
        "schema_version": 1,
        "operation": "build_preflight",
        "target": target,
        "expected_identity": expected,
        "actual_identity": {key: actual.get(key) for key in expected},
        "identity_checks": checks,
        "declared_load_commands": [{
            "slice_index": index,
            "architecture": item["architecture"],
            "dependencies": item.get("dependencies", []),
            "rpaths": item.get("rpaths", []),
        } for index, item in enumerate(actual["slices"])],
        "runtime_dependency_resolution_verified": False,
        "declared_platform_matches_target": bool(compatible_slices),
        "apple_toolchain": toolchain,
        "blockers": blockers,
        "preflight_passed": not blockers,
        "binary_modified": False,
        "sdk_loaded": False,
        "runtime_verified": False,
        "coverage": "Artifact identity, declared platform, load commands and developer tool availability only; dynamic loading, ABI, linking, signing and runtime remain unverified.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("framework", type=Path)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--output", type=Path, help="Create a new JSON evidence file; never overwrite an existing file")
    args = parser.parse_args(argv)
    try:
        reference = json.loads(REFERENCE.read_text(encoding="utf-8"))
        actual = inspect_framework(args.framework)
        report = evaluate(actual, reference, args.target, apple_toolchain(args.target))
        serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as output:
                output.write(serialized)
    except (InspectionError, OSError, ValueError, KeyError, TypeError) as error:
        print("Build preflight input could not be inspected: " + str(error), file=sys.stderr)
        return 1
    print(serialized, end="")
    return 0 if report["preflight_passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
