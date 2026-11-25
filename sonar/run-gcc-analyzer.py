#!/usr/bin/env python3
"""Run GCC -fanalyzer over project sources using compile_commands.json."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    if len(sys.argv) != 2:
        print("usage: run-gcc-analyzer.py OUTPUT", file=sys.stderr)
        return 2

    database = json.loads((ROOT / "compile_commands.json").read_text())
    chunks = []
    for entry in database:
        source = entry.get("file", "")
        if not source.endswith(".c") or "/src/dhcp/" in source:
            continue
        arguments = entry.get("arguments") or []
        cleaned = []
        skip_output = False
        for argument in arguments:
            if skip_output:
                skip_output = False
                continue
            if argument == "-o":
                skip_output = True
                continue
            if argument != "-c":
                cleaned.append(argument)
        cleaned.extend(["-fanalyzer", "-fsyntax-only"])
        result = subprocess.run(
            cleaned,
            cwd=entry.get("directory", ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        chunks.append(result.stderr)

    Path(sys.argv[1]).write_text("\n".join(chunks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
