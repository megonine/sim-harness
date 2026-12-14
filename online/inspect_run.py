"""Read retained harness artifacts and report lifecycle/provenance without payloads."""

import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path


MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_TOTAL_LOG_BYTES = 64 * 1024 * 1024
CASE_LOG = re.compile(r"(docs_[A-Za-z0-9_-]+)/(harness|crash)\.log\Z")
START = re.compile(r"^=== harness start pid=([0-9]{1,10})[ \t\r]*$", re.MULTILINE)
DONE = re.compile(r"^=== harness done phase=([0-9]+) ===\s*$", re.MULTILINE)
REQUESTED_PHASE = re.compile(r"^baseURL=[^\r\n]* phase=([0-9]{1,3})[ \t\r]*$", re.MULTILINE)
VERSION = re.compile(r"^getVersion NSString len=[0-9]+ value=([0-9]+\.[0-9]+\.[0-9]+)\s*$", re.MULTILINE)
IDENTITY = re.compile(r"^framework_sha256=([0-9a-fA-F]{64})\s*$", re.MULTILINE)
SIGNAL = re.compile(r"^=== SIGNAL ([0-9]{1,2}) \(", re.MULTILINE)
FATAL_DARWIN_SIGNALS = {4, 5, 6, 8, 10, 11, 12}
STAGES = {
    "phase start", "phase done", "A:getVersion", "B:initializeKeys",
    "C:configure", "D:pump", "D:getSensorData", "D:manager",
    "D:collectTestData", "D:pump2", "D:fetchOrRefreshDSC", "D:dscwait",
    "D:dscstate", "D:signals", "D:webview", "E:inject", "F:jsprobe",
}


class RunInspectionError(ValueError):
    """A retained archive cannot be inspected within the defined bounds."""


def _summarize(harness, crash, harness_present, crash_present):
    starts = list(START.finditer(harness))
    latest = harness[starts[-1].start():] if starts else ""
    versions = sorted(set(VERSION.findall(latest)))
    identities = sorted(set(value.lower() for value in IDENTITY.findall(latest)))
    signals = [int(value) for value in SIGNAL.findall(crash)]
    fatal = sorted(set(signals) & FATAL_DARWIN_SIGNALS)
    stages = [value for value in re.findall(r"^HEARTBEAT [0-9]+ ([^\r\n]+)$", latest, re.MULTILINE) if value in STAGES]
    completion_phases = [int(value) for value in DONE.findall(latest)]
    requested_phases = [int(value) for value in REQUESTED_PHASE.findall(latest)]
    completed = bool(completion_phases)
    if not starts:
        status = "missing-session"
    elif fatal:
        status = "fatal-signal-recorded"
    elif crash.strip() and not signals:
        status = "unrecognized-crash-record"
    elif signals:
        status = "signal-recorded"
    elif not crash_present:
        status = "missing-crash-log"
    elif len(completion_phases) > 1:
        status = "ambiguous-completion"
    elif len(requested_phases) > 1:
        status = "ambiguous-requested-phase"
    elif completed and requested_phases and completion_phases != requested_phases:
        status = "phase-mismatch"
    elif not completed:
        status = "incomplete-session"
    else:
        status = "completion-observed"
    return {
        "status": status,
        "harness_log_present": harness_present,
        "crash_log_present": crash_present,
        "session_count": len(starts),
        "latest_session_pid": int(starts[-1].group(1)) if starts else None,
        "appended_sessions": len(starts) > 1,
        "latest_session_completion_observed": completed,
        "latest_session_completion_phases": completion_phases,
        "latest_session_requested_phases": requested_phases,
        "latest_session_versions": versions,
        "latest_session_framework_sha256": identities,
        "latest_known_stage": stages[-1] if stages else None,
        "recorded_signals": signals,
        "fatal_signals": fatal,
        "termination_signal_recorded": 15 in signals,
        "signal_scope": "entire-cumulative-crash-log",
        "signal_session_attribution": "unavailable",
    }


def inspect_run(path):
    """Read only allowlisted logs directly from ZIP; never extract or execute them."""
    path = Path(path)
    try:
        if not path.is_file() or path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise RunInspectionError("Archive is missing or exceeds the 512 MiB bound")
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
        cases = {}
        total_log_bytes = 0
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                match = CASE_LOG.fullmatch(item.filename)
                if not match:
                    continue
                case, kind = match.groups()
                logs = cases.setdefault(case, {})
                if kind in logs:
                    raise RunInspectionError("Duplicate case log in archive")
                if len(cases) > 64 or item.file_size > MAX_LOG_BYTES or item.flag_bits & 1:
                    raise RunInspectionError("Case/log bound exceeded or encrypted log")
                total_log_bytes += item.file_size
                if total_log_bytes > MAX_TOTAL_LOG_BYTES:
                    raise RunInspectionError("Combined log size exceeds the 64 MiB bound")
                with archive.open(item) as source:
                    content = source.read(MAX_LOG_BYTES + 1)
                if len(content) > MAX_LOG_BYTES:
                    raise RunInspectionError("Log exceeds the 16 MiB bound")
                logs[kind] = content.decode("utf-8", "replace")
        return {
            "artifact_sha256": digest.hexdigest(),
            "cases": {
                name: _summarize(logs.get("harness", ""), logs.get("crash", ""), "harness" in logs, "crash" in logs)
                for name, logs in sorted(cases.items())
            },
            "limitations": [
                "Completion is a harness marker, not an SDK semantic or service success assertion.",
                "Appended crash records cannot be assigned to an individual session.",
                "Framework identity markers are log declarations, not independently verified binary hashes.",
                "Payload files, defaults, credentials, URLs and raw stack frames are not returned.",
            ],
        }
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
        raise RunInspectionError("Cannot read a valid unencrypted ZIP artifact") from error


def acceptance_errors(report, expected_version=None, expected_framework_sha256=None, expected_phase=None, expected_cases=None):
    errors = []
    if not report["cases"]:
        errors.append("No supported case logs found")
    if expected_cases is not None and set(report["cases"]) != set(expected_cases):
        errors.append("Artifact case set does not match the expected cases")
    for name, case in report["cases"].items():
        if case["status"] != "completion-observed":
            errors.append(f"{name}: {case['status']}")
        if case["appended_sessions"]:
            errors.append(f"{name}: cumulative sessions require separate provenance")
        if expected_version and case["latest_session_versions"] != [expected_version]:
            errors.append(f"{name}: expected version not established")
        if expected_framework_sha256 and case["latest_session_framework_sha256"] != [expected_framework_sha256.lower()]:
            errors.append(f"{name}: expected framework identity not established")
        if expected_phase is not None and case["latest_session_completion_phases"] != [expected_phase]:
            errors.append(f"{name}: expected completed phase not established")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--expected-version")
    parser.add_argument("--expected-framework-sha256")
    parser.add_argument("--expected-phase", type=int, help="Require exactly one completion of this phase")
    parser.add_argument("--expected-case", action="append", help="Expected docs_ case name; repeat to require an exact case set")
    args = parser.parse_args(argv)
    if args.expected_version is not None and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.expected_version):
        parser.error("--expected-version must have three numeric components")
    if args.expected_framework_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.expected_framework_sha256):
        parser.error("--expected-framework-sha256 requires 64 hexadecimal characters")
    if args.expected_phase is not None and args.expected_phase < 0:
        parser.error("--expected-phase must be nonnegative")
    if args.expected_case is not None and (
        len(args.expected_case) > 64
        or len(set(args.expected_case)) != len(args.expected_case)
        or any(not re.fullmatch(r"docs_[A-Za-z0-9_-]+", value) for value in args.expected_case)
    ):
        parser.error("--expected-case requires distinct docs_ case names (maximum 64)")
    try:
        report = inspect_run(args.artifact)
    except RunInspectionError as error:
        print(f"Artifact inspection failed: {error}", file=sys.stderr)
        return 1
    report["acceptance_errors"] = acceptance_errors(report, args.expected_version, args.expected_framework_sha256, args.expected_phase, args.expected_case)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 2 if report["acceptance_errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
