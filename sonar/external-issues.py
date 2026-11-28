#!/usr/bin/env python3
"""Convert analyzer reports into SonarQube generic issue reports."""

import argparse
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# engine -> severity -> (type, severity, softwareQuality, impact, cleanCodeAttribute)
SEVERITY = {
    "cppcheck": {
        "error": ("BUG", "CRITICAL", "RELIABILITY", "HIGH", "LOGICAL"),
        "warning": ("BUG", "MAJOR", "RELIABILITY", "MEDIUM", "LOGICAL"),
        "performance": ("CODE_SMELL", "MAJOR", "MAINTAINABILITY", "MEDIUM", "EFFICIENT"),
        "portability": ("CODE_SMELL", "MINOR", "MAINTAINABILITY", "LOW", "FOCUSED"),
        "style": ("CODE_SMELL", "MINOR", "MAINTAINABILITY", "LOW", "CONVENTIONAL"),
        "information": ("CODE_SMELL", "INFO", "MAINTAINABILITY", "INFO", "CONVENTIONAL"),
    },
    "shellcheck": {
        "error": ("BUG", "CRITICAL", "RELIABILITY", "HIGH", "LOGICAL"),
        "warning": ("CODE_SMELL", "MAJOR", "MAINTAINABILITY", "MEDIUM", "LOGICAL"),
        "info": ("CODE_SMELL", "MINOR", "MAINTAINABILITY", "LOW", "CONVENTIONAL"),
        "style": ("CODE_SMELL", "INFO", "MAINTAINABILITY", "INFO", "CONVENTIONAL"),
    },
    "gcc-analyzer": {
        "default": ("BUG", "MAJOR", "RELIABILITY", "MEDIUM", "LOGICAL"),
    },
    "clang-tidy": {
        "bug": ("BUG", "MAJOR", "RELIABILITY", "MEDIUM", "LOGICAL"),
        "smell": ("CODE_SMELL", "MINOR", "MAINTAINABILITY", "LOW", "CONVENTIONAL"),
        "performance": ("CODE_SMELL", "MINOR", "MAINTAINABILITY", "LOW", "EFFICIENT"),
    },
    "flawfinder": {
        "default": ("VULNERABILITY", "CRITICAL", "SECURITY", "HIGH", "TRUSTWORTHY"),
    },
    "cppcheck-y2038": {
        "default": ("BUG", "MINOR", "RELIABILITY", "LOW", "LOGICAL"),
    },
}

DIAGNOSTIC = re.compile(
    r"^(?P<file>[^:\n]+):(?P<line>\d+):(?:(?P<column>\d+):)?\s*"
    r"(?P<kind>warning|error):\s*(?P<message>.+?)"
    r"(?:\s+\[(?P<rule>[^\]]+)\])?\s*$"
)


def relative(path):
    path = Path(path)
    if not path.is_absolute():
        path = ROOT / path
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return os.path.relpath(path, ROOT)


def text_range(line, end_line=None):
    result = {"startLine": int(line)}
    if end_line and int(end_line) > int(line):
        result["endLine"] = int(end_line)
    return result


class Report:
    def __init__(self):
        self.rules = {}
        self.issues = []

    def add(self, engine, rule_id, severity, message, file_path, *, line,
            end_line=None, description=None, secondary=None):
        severity = severity if severity in SEVERITY[engine] else "style"
        rule_type, rule_severity, quality, impact, attribute = SEVERITY[engine][severity]
        key = (engine, rule_id)
        if key not in self.rules:
            self.rules[key] = {
                "id": rule_id,
                "name": f"{engine} {rule_id}",
                "description": description or f"{engine} rule {rule_id}",
                "engineId": engine,
                "cleanCodeAttribute": attribute,
                "type": rule_type,
                "severity": rule_severity,
                "impacts": [{"softwareQuality": quality, "severity": impact}],
            }
        issue = {
            "ruleId": rule_id,
            "primaryLocation": {
                "message": message,
                "filePath": relative(file_path),
                "textRange": text_range(line, end_line),
            },
        }
        if secondary:
            locations = []
            for entry in secondary:
                if not entry.get("file"):
                    continue
                locations.append({
                    "message": entry.get("message", "Related location"),
                    "filePath": relative(entry["file"]),
                    "textRange": {"startLine": int(entry.get("line", 1))},
                })
            if locations:
                issue["secondaryLocations"] = locations
        self.issues.append(issue)

    def write(self, output):
        payload = {"rules": list(self.rules.values()), "issues": self.issues}
        Path(output).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def add_cppcheck(report, path, skip_y2038=False):
    root = ET.parse(path).getroot()
    for error in root.findall(".//error"):
        rule_id = error.get("id", "cppcheck")
        if skip_y2038 and rule_id.startswith("y2038"):
            continue
        locations = error.findall("location")
        if not locations:
            continue
        primary = locations[0]
        report.add(
            engine="cppcheck",
            rule_id=rule_id,
            severity=error.get("severity", "style"),
            message=error.get("msg", rule_id),
            file_path=primary.get("file", ""),
            line=primary.get("line", 1),
            description=error.get("verbose") or error.get("msg") or rule_id,
            secondary=[
                {"file": loc.get("file"), "line": loc.get("line"),
                 "message": loc.get("info") or "Related location"}
                for loc in locations[1:]
            ],
        )


def add_y2038(report, path):
    root = ET.parse(path).getroot()
    for error in root.findall(".//error"):
        rule_id = error.get("id", "")
        if not rule_id.startswith("y2038"):
            continue
        locations = error.findall("location")
        if not locations:
            continue
        primary = locations[0]
        report.add(
            engine="cppcheck-y2038",
            rule_id=rule_id,
            severity="default",
            message=error.get("msg", rule_id),
            file_path=primary.get("file", ""),
            line=primary.get("line", 1),
            description=error.get("verbose") or error.get("msg") or rule_id,
        )


def add_shellcheck(report, path):
    entries = json.loads(Path(path).read_text())
    for entry in entries:
        report.add(
            engine="shellcheck",
            rule_id=f"SC{entry.get('code', 0)}",
            severity=entry.get("level", "warning"),
            message=entry.get("message", "ShellCheck finding"),
            file_path=entry.get("file", ""),
            line=entry.get("line", 1),
            end_line=entry.get("endLine"),
        )


def add_diagnostics(report, path, engine, accept=None, severity_for=None):
    for line in Path(path).read_text(errors="replace").splitlines():
        match = DIAGNOSTIC.match(line)
        if not match:
            continue
        rule = match.group("rule")
        if not rule or (accept and not accept(rule)):
            continue
        if rule.startswith("clang-diagnostic-"):
            continue
        report.add(
            engine=engine,
            rule_id=rule,
            severity=severity_for(rule) if severity_for else "default",
            message=match.group("message"),
            file_path=match.group("file"),
            line=match.group("line"),
        )


FLAWFINDER_IGNORED = {"FF1017", "FF1019", "FF1030", "FF1044"}


def add_flawfinder(report, path):
    data = json.loads(Path(path).read_text())
    for run in data.get("runs", []):
        for result in run.get("results", []):
            if result.get("level") != "error":
                continue
            if result.get("ruleId") in FLAWFINDER_IGNORED:
                continue
            location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            report.add(
                engine="flawfinder",
                rule_id=result.get("ruleId", "flawfinder"),
                severity="default",
                message=result.get("message", {}).get("text", "Flawfinder finding"),
                file_path=location.get("artifactLocation", {}).get("uri", ""),
                line=location.get("region", {}).get("startLine", 1),
            )


def clang_tidy_severity(rule):
    if rule.startswith("clang-analyzer-"):
        return "bug"
    if rule.startswith("performance-"):
        return "performance"
    return "smell"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cppcheck")
    parser.add_argument("--y2038")
    parser.add_argument("--shellcheck")
    parser.add_argument("--gcc")
    parser.add_argument("--clang-tidy")
    parser.add_argument("--flawfinder")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    report = Report()
    if args.cppcheck:
        add_cppcheck(report, args.cppcheck, skip_y2038=bool(args.y2038))
    if args.y2038:
        add_y2038(report, args.y2038)
    if args.shellcheck:
        add_shellcheck(report, args.shellcheck)
    if args.gcc:
        add_diagnostics(
            report, args.gcc, "gcc-analyzer",
            accept=lambda rule: rule.startswith("-Wanalyzer-"),
        )
    if args.clang_tidy:
        add_diagnostics(
            report, args.clang_tidy, "clang-tidy",
            accept=lambda rule: rule.startswith(("clang-analyzer-", "bugprone-", "performance-")),
            severity_for=clang_tidy_severity,
        )
    if args.flawfinder:
        add_flawfinder(report, args.flawfinder)
    report.write(args.output)
    print(f"{len(report.issues)} issues, {len(report.rules)} rules -> {args.output}")


if __name__ == "__main__":
    main()
