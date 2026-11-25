#!/usr/bin/env bash
# Run the SonarQube analysis for ha-dhcpc.
# Token: SONAR_TOKEN env var, or ~/.config/sonar/ha-dhcpc.token (mode 600).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

token="${SONAR_TOKEN:-}"
if [[ -z "$token" && -r "$HOME/.config/sonar/ha-dhcpc.token" ]]; then
  token="$(tr -d '\n' < "$HOME/.config/sonar/ha-dhcpc.token")"
fi
if [[ -z "$token" ]]; then
  echo "error: set SONAR_TOKEN or create $HOME/.config/sonar/ha-dhcpc.token" >&2
  exit 1
fi
export SONAR_TOKEN="$token"

scanner="${SONAR_SCANNER:-}"
if [[ -z "$scanner" ]]; then
  scanner="$(find "$HOME/.local/opt" -maxdepth 3 -path '*/bin/sonar-scanner' -type f 2>/dev/null | sort -V | tail -1 || true)"
fi
if [[ -z "$scanner" || ! -x "$scanner" ]]; then
  echo "error: sonar-scanner not found; set SONAR_SCANNER to its path" >&2
  exit 1
fi

reports="$root/sonar/reports"
mkdir -p "$reports"
converter_args=()

if command -v cppcheck >/dev/null 2>&1; then
  echo "==> cppcheck"
  cppcheck --enable=warning,performance,portability,style \
    --inline-suppr --std=c11 --language=c \
    --suppress=missingIncludeSystem \
    --suppress=variableScope:src/dhcp/* \
    --suppress=constVariablePointer:src/dhcp/* \
    --suppress=constParameterPointer:src/dhcp/* \
    --suppress=unreadVariable:src/dhcp/* \
    --suppress=redundantAssignment:src/dhcp/* \
    --suppress=unreachableCode:src/dhcp/* \
    --xml --xml-version=2 --quiet \
    src include 2>"$reports/cppcheck.xml" || true
  if [[ -s "$reports/cppcheck.xml" ]]; then
    converter_args+=(--cppcheck "$reports/cppcheck.xml")
  fi
  echo "==> cppcheck y2038 addon"
  cppcheck --addon=y2038 --enable=style --inline-suppr --std=c11 --language=c \
    --suppress=missingIncludeSystem \
    --suppress=variableScope:src/dhcp/* \
    --suppress=constVariablePointer:src/dhcp/* \
    --suppress=constParameterPointer:src/dhcp/* \
    --suppress=unreadVariable:src/dhcp/* \
    --suppress=redundantAssignment:src/dhcp/* \
    --suppress=unreachableCode:src/dhcp/* \
    --xml --xml-version=2 --quiet \
    src include 2>"$reports/cppcheck-y2038.xml" || true
  find src include -name '*.c.*.dump' -delete
  if [[ -s "$reports/cppcheck-y2038.xml" ]]; then
    converter_args+=(--y2038 "$reports/cppcheck-y2038.xml")
  fi
else
  echo "warning: cppcheck not installed; skipping C issues" >&2
fi

if command -v bear >/dev/null 2>&1 && [[ "${SONAR_SKIP_BEAR:-0}" != "1" ]]; then
  echo "==> bear (compile_commands.json)"
  bear -- make -B >"$reports/bear.log" 2>&1 || echo "warning: bear failed" >&2
fi

if [[ -f compile_commands.json ]]; then
  echo "==> gcc -fanalyzer"
  python3 "$root/sonar/run-gcc-analyzer.py" "$reports/gcc-analyzer.txt"
  converter_args+=(--gcc "$reports/gcc-analyzer.txt")

  if command -v clang-tidy >/dev/null 2>&1; then
    echo "==> clang-tidy"
    clang-tidy -p . --quiet src/*.c >"$reports/clang-tidy.txt" 2>"$reports/clang-tidy.err" || true
    if [[ -s "$reports/clang-tidy.txt" ]]; then
      converter_args+=(--clang-tidy "$reports/clang-tidy.txt")
    fi
  fi
fi

if command -v flawfinder >/dev/null 2>&1; then
  echo "==> flawfinder"
  flawfinder --sarif src include >"$reports/flawfinder.sarif" 2>/dev/null || true
  if [[ -s "$reports/flawfinder.sarif" ]]; then
    converter_args+=(--flawfinder "$reports/flawfinder.sarif")
  fi
fi

if command -v shellcheck >/dev/null 2>&1; then
  mapfile -t shell_files < <(
    find . \( -path ./.git -o -path ./build -o -path ./captures \
      -o -path ./failover-captures -o -path ./reboot-captures \
      -o -path ./sonar/reports \) -prune -o -type f \
      \( -name '*.sh' -o -path './etc/init.d/ha-dhcpc' \) -printf '%P\n' | sort
  )
  if ((${#shell_files[@]})); then
    echo "==> shellcheck (${#shell_files[@]} files)"
    shellcheck -f json "${shell_files[@]}" >"$reports/shellcheck.json" || true
    if [[ -s "$reports/shellcheck.json" ]]; then
      converter_args+=(--shellcheck "$reports/shellcheck.json")
    fi
  fi
else
  echo "warning: shellcheck not installed; skipping shell issues" >&2
fi

scanner_args=()
if ((${#converter_args[@]})); then
  echo "==> converting reports to SonarQube generic issues"
  python3 "$root/sonar/external-issues.py" "${converter_args[@]}" \
    --output "$reports/sonar-generic.json"
  scanner_args+=(-Dsonar.externalIssuesReportPaths="$reports/sonar-generic.json")
fi

echo "==> sonar-scanner"
exec "$scanner" "${scanner_args[@]}" "$@"
