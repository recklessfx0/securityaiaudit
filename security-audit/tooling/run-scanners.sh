#!/usr/bin/env bash
# Safe, read-only scanner runner (POSIX/Git Bash/WSL). Equivalent to: audit.py scan
# Usage: security-audit/tooling/run-scanners.sh [target_dir] [report_dir]
# Runs whatever is installed and never installs anything. Writes raw outputs to <report_dir>/raw/ and a
# ran/skipped table to <report_dir>/raw/_tools.tsv.
#
# Network: some tools talk to the network (Semgrep registry rules, OSV/npm/PyPI advisory lookups, DB updates).
# OFFLINE defaults to 1; set OFFLINE=0 to opt in. Secrets are NEVER verified against live services
# (trufflehog runs with --no-verification, gitleaks with --redact) and secret values are redacted here.
set -uo pipefail
umask 077
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"            # .../security-audit/tooling
TARGET="${1:-.}"; REPORT="${2:-security-audit-report}"; OFFLINE="${OFFLINE:-1}"
[ -d "$TARGET" ] || { echo "no such directory: $TARGET" >&2; exit 1; }
if [ "${RUN:-0}" != "1" ]; then
  echo "External scanners are optional. This script is plan-only by default."
  echo "Review: python3 \"$SELF/audit.py\" tools --installed"
  echo "Plan:   python3 \"$SELF/audit.py\" scan \"$TARGET\" --plan"
  echo "After the owner approves: RUN=1 $0 \"$TARGET\" \"$REPORT\""
  echo "Or use audit.py scan --run --tools <ids> for a per-tool decision."
  exit 0
fi
mkdir -p "$REPORT/raw" && REPORT="$(cd "$REPORT" && pwd)"; RAW="$REPORT/raw"   # absolute, so it survives the cd below
cd "$TARGET" || { echo "cannot cd to $TARGET" >&2; exit 1; }
LOG="$RAW/_runner.log"; : > "$LOG"; TOOLS="$RAW/_tools.tsv"
printf 'tool\tresult\tversion\toutput\tnote\n' > "$TOOLS"
TMO="${SCAN_TIMEOUT:-300}"
have() { command -v "$1" >/dev/null 2>&1; }
runner() { if have timeout; then timeout "$TMO" "$@"; else "$@"; fi; }
version_of() {
  local n="$1" bin="$1"
  case "$n" in
    trivy-fs) bin=trivy ;; npm-audit) bin=npm ;; yarn-audit) bin=yarn ;; pnpm-audit) bin=pnpm ;;
    composer-audit) bin=composer ;; hadolint:* ) bin=hadolint ;;
  esac
  have "$bin" || { printf -- '-'; return; }
  "$bin" --version 2>/dev/null | head -1 | tr '\t' ' ' | tr -d '\r' | cut -c1-80 || printf -- '-'
}
run() { # run <name> <outfile> <cmd...>
  local name="$1" out="$2"; shift 2
  local ver; ver="$(version_of "$name")"
  echo "[run] $name" | tee -a "$LOG"
  if ( runner "$@" ) >"$RAW/$out" 2>>"$LOG"; then
    printf '%s\tran\t%s\t%s\t\n' "$name" "$ver" "$out" >> "$TOOLS"
  else
    echo "[warn] $name exited non-zero (findings or error) - see $RAW/$out" | tee -a "$LOG"
    printf '%s\tran (non-zero exit: findings or error)\t%s\t%s\t\n' "$name" "$ver" "$out" >> "$TOOLS"
  fi
}
skip() { echo "[skip] $1 ${2:-not installed}" | tee -a "$LOG"; printf '%s\tskipped: %s\t-\t-\t\n' "$1" "${2:-not installed}" >> "$TOOLS"; }
net()  { [ "$OFFLINE" = "1" ] && { skip "$1" "needs network (OFFLINE=1)"; return 1; }; return 0; }
redact_lines() { sed -E 's/^([^:]*:[0-9]+:)(.{4}).*(.{2})$/\1\2...\3 [redacted]/'; }

# Never audit the audit pack itself or previous reports (the pack's evals are deliberately vulnerable).
EXCL_DIRS=(node_modules vendor .git dist build .venv venv __pycache__ .next .nuxt .claude .agents .cursor .codex .gemini target coverage .terraform Pods security-audit-report)
[ -f security-audit/00-methodology.md ] && EXCL_DIRS+=(security-audit)
[ -f .claude/security-audit/00-methodology.md ] && EXCL_DIRS+=(.claude/security-audit)
GREP_EXCL=(); FIND_EXCL=(); SG_EXCL=()
for d in "${EXCL_DIRS[@]}"; do
  GREP_EXCL+=(--exclude-dir="${d##*/}"); FIND_EXCL+=(-not -path "./$d/*"); SG_EXCL+=(--exclude "$d")
done
echo "excluded dirs: ${EXCL_DIRS[*]}" >> "$LOG"
echo "offline: $OFFLINE; timeout: ${TMO}s" >> "$LOG"
has_ext() { find . -type f -name "*.$1" "${FIND_EXCL[@]}" 2>/dev/null | head -1 | grep -q .; }
IS_GIT=0; git rev-parse --is-inside-work-tree >/dev/null 2>&1 && IS_GIT=1

echo "== inventory ==" | tee -a "$LOG"
{ echo "files by extension:"; find . -type f "${FIND_EXCL[@]}" | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -25; } > "$RAW/inventory.txt"
git ls-files 2>/dev/null | grep -Ei '\.(env|pem|key|p12|pfx|sql|sqlite|db|bak|old|orig|zip|tar|gz|log)$|id_rsa|\.htpasswd|phpinfo|adminer' > "$RAW/risky-files.txt" || true

echo "== secrets ==" | tee -a "$LOG"
if have gitleaks; then
  GL=(gitleaks detect --source . --no-banner --redact --report-format json --report-path "$RAW/gitleaks.json")
  if [ "$IS_GIT" = 1 ]; then GL+=(--log-opts="--all"); else GL+=(--no-git); fi
  run gitleaks gitleaks.log "${GL[@]}"
else skip gitleaks; fi
if have trufflehog; then
  if [ "$IS_GIT" = 1 ]; then
    run trufflehog trufflehog.raw.json trufflehog git "file://$PWD" --no-update --no-verification --json
  else
    run trufflehog trufflehog.raw.json trufflehog filesystem "$PWD" --no-update --no-verification --json
  fi
  if [ -f "$RAW/trufflehog.raw.json" ]; then
    sed -E 's/"(Raw|RawV2|raw|raw_v2)"\s*:\s*"(?:[^"\\]|\\.)*"/"\1":"[REDACTED]"/g' "$RAW/trufflehog.raw.json" > "$RAW/trufflehog.json" && rm -f "$RAW/trufflehog.raw.json"
  fi
else skip trufflehog; fi

echo "== dependencies / SBOM ==" | tee -a "$LOG"
if have osv-scanner; then net osv-scanner && run osv-scanner osv.json osv-scanner --recursive --format json .; else skip osv-scanner; fi
if have trivy; then
  TRIVY_NET=(); [ "$OFFLINE" = "1" ] && TRIVY_NET=(--skip-db-update --offline-scan)
  run trivy-fs trivy-fs.json trivy fs ${TRIVY_NET[@]+"${TRIVY_NET[@]}"} --scanners vuln,misconfig --format json "${SG_EXCL[@]/--exclude/--skip-dirs}" .
else skip trivy; fi
if have syft; then run syft sbom.cdx.json syft . -o cyclonedx-json; else skip syft; fi
[ -f composer.lock ]  && have composer     && net composer-audit && run composer-audit composer-audit.json composer audit --format=json
[ -f package-lock.json ] && have npm       && net npm-audit      && run npm-audit npm-audit.json npm audit --omit=dev --json
[ -f yarn.lock ]      && have yarn         && net yarn-audit      && run yarn-audit yarn-audit.json yarn npm audit --json
[ -f pnpm-lock.yaml ] && have pnpm         && net pnpm-audit      && run pnpm-audit pnpm-audit.json pnpm audit --json
{ [ -f requirements.txt ] || [ -f pyproject.toml ]; } && have pip-audit && net pip-audit && run pip-audit pip-audit.json pip-audit -f json
[ -f go.mod ]         && have govulncheck  && net govulncheck    && run govulncheck govulncheck.txt govulncheck ./...
[ -f Cargo.lock ]     && have cargo-audit  && net cargo-audit    && run cargo-audit cargo-audit.json cargo audit --json
[ -f Gemfile.lock ]   && have bundler-audit && run bundler-audit bundler-audit.txt bundler-audit check

echo "== SAST ==" | tee -a "$LOG"
if have semgrep; then
  CFG=()
  [ "$OFFLINE" = "1" ] || CFG+=(--config p/security-audit --config p/owasp-top-ten)
  [ -f "$SELF/semgrep/custom-rules.yml" ] && CFG+=(--config "$SELF/semgrep/custom-rules.yml")
  if [ ${#CFG[@]} -gt 0 ]; then run semgrep semgrep.sarif semgrep scan "${CFG[@]}" "${SG_EXCL[@]}" --sarif --metrics=off --quiet .
  else skip semgrep "no offline rules found"; fi
else skip semgrep; fi
if has_ext php; then
  [ -x vendor/bin/psalm ] && run psalm psalm.json vendor/bin/psalm --taint-analysis --output-format=json --no-progress
  [ -x vendor/bin/psalm ] || { have psalm && run psalm psalm.json psalm --taint-analysis --output-format=json --no-progress; }
  [ -x vendor/bin/phpstan ] && run phpstan phpstan.json vendor/bin/phpstan analyse --level=max --error-format=json --no-progress
fi
if has_ext py; then
  if have bandit; then run bandit bandit.json bandit -r . -ll -f json -x "$(IFS=,; echo "${EXCL_DIRS[*]/#/./}")"; else skip bandit; fi
fi
[ -f Gemfile ] && have brakeman && run brakeman brakeman.json brakeman -q -A -f json
[ -f go.mod ]  && have gosec    && run gosec gosec.json gosec -fmt json ./...
if has_ext sh && have shellcheck; then
  run shellcheck shellcheck.json bash -c 'find . -name "*.sh" "$@" -print0 | xargs -0 shellcheck -f json1' _ "${FIND_EXCL[@]}"
fi

echo "== IaC / containers / CI ==" | tee -a "$LOG"
if have checkov; then run checkov checkov.json checkov -d . --quiet -o json --skip-path "$(IFS=,; echo "${EXCL_DIRS[*]}")"; else skip checkov; fi
if have hadolint; then
  find . -iname 'Dockerfile*' "${FIND_EXCL[@]}" | while IFS= read -r f; do
    out="hadolint-$(echo "$f" | tr '/.' '__').json"
    run "hadolint:$f" "$out" hadolint -f json "$f"
  done
else skip hadolint; fi
if [ -d .github/workflows ]; then
  if have zizmor; then run zizmor zizmor.json zizmor --format json .github/workflows; else skip zizmor; fi
  if have actionlint; then run actionlint actionlint.txt actionlint; else skip actionlint; fi
fi

echo "== quick grep sweeps (fallback when tools are missing) ==" | tee -a "$LOG"
grep -RInE "${GREP_EXCL[@]}" "(eval\(|assert\(|unserialize\(|pickle\.loads|yaml\.load\(|shell_exec|passthru|proc_open|popen\(|os\.system|child_process|Runtime\.getRuntime\(\)\.exec|innerHTML|dangerouslySetInnerHTML|document\.write|verify\s*=\s*False|VERIFYPEER|rejectUnauthorized\s*:\s*false|InsecureSkipVerify|md5\(|sha1\(|mt_rand\(|Math\.random\(\))" . > "$RAW/grep-dangerous-sinks.txt" 2>/dev/null
grep -RInoE "${GREP_EXCL[@]}" "(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|xox[abprs]-[0-9A-Za-z-]{10,}|gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,}|sk_live_[0-9A-Za-z]{16,}|\bsk-(proj-|ant-)?[0-9A-Za-z_-]{20,}|AIza[0-9A-Za-z_-]{35}|[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})" . 2>/dev/null | redact_lines > "$RAW/grep-secret-patterns.txt"
grep -RInE "${GREP_EXCL[@]}" "\\\$_(GET|POST|REQUEST|COOKIE)\[[^]]+\][^;]*(query|exec|include|require|echo|print|system|file_)" --include=*.php . > "$RAW/grep-php-taint-hints.txt" 2>/dev/null
printf 'native-grep\tran\tbuilt-in\tgrep-*.txt, risky-files.txt, inventory.txt\tbuilt-in fallback always runs\n' >> "$TOOLS"
NET_OK=false; [ "$OFFLINE" = "1" ] || NET_OK=true
printf '{"generated":"%s","mode":"external","approved":["all-installed"],"declined":[],"not_installed":[],"network_allowed":%s,"native_sweeps":true,"note":"RUN=1 batch approval"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$NET_OK" > "$RAW/_consent.json"
echo "== redact raw secret matches ==" | tee -a "$LOG"
find "$RAW" -type f \( -name '*.json' -o -name '*.sarif' -o -name '*.txt' \) ! -name '_tools.tsv' -print0 2>/dev/null |
while IFS= read -r -d '' f; do
  sed -E -i \
    -e 's/(AKIA[0-9A-Z]{4})[0-9A-Z]{12}([0-9A-Z]{2})/\1...\2/g' \
    -e 's/(gh[pousr]_[0-9A-Za-z]{4})[0-9A-Za-z]{26,}([0-9A-Za-z]{2})/\1...\2/g' \
    -e 's/(xox[abprs]-[0-9A-Za-z-]{4})[0-9A-Za-z-]{6,}([0-9A-Za-z-]{2})/\1...\2/g' \
    -e 's/(sk_live_[0-9A-Za-z]{4})[0-9A-Za-z]{10,}([0-9A-Za-z]{2})/\1...\2/g' \
    -e 's/([MN][A-Za-z0-9]{4})[A-Za-z0-9]{16,}\.([A-Za-z0-9_-]{4})[A-Za-z0-9_-]*([A-Za-z0-9_-]{2})/\1...\2...\3/g' \
    "$f" 2>/dev/null || true
done
echo "== done. Raw outputs: $RAW  (tool table: $TOOLS) ==" | tee -a "$LOG"
