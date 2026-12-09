# Shell / Bash / PowerShell / deployment scripts

## Sink grep
`eval|\$\(.*\$[A-Za-z_{]|`.*\$|sh -c|bash -c|curl.*\|\s*(ba)?sh|wget.*\|\s*(ba)?sh|chmod\s+(-R\s+)?7[0-9][0-9]|chmod 777|sudo|rm -rf\s+\$|mktemp|/tmp/|>\s*/etc|passwd|ssh-keygen|StrictHostKeyChecking=no|--insecure|-k\b|PASSWORD=|TOKEN=|set \+e|IFS=`
## Patterns
Unquoted variables (word splitting/globbing → injection), `eval`/`bash -c` with external data, `rm -rf "$VAR/"` with empty var (use `${VAR:?}`), predictable `/tmp` files (use `mktemp`), missing `set -Eeuo pipefail`, secrets on command line (visible in `ps`) or in history, `curl | bash` installers, `StrictHostKeyChecking=no`, world-writable files/dirs, cron jobs running writable scripts as root (privilege escalation), `sudo` with wildcards, PATH hijack (relative commands in root scripts), backup scripts leaving dumps world-readable, PowerShell `Invoke-Expression`, `-ExecutionPolicy Bypass`, `Invoke-WebRequest | iex`.
## Tools
`shellcheck -S warning` · `shfmt` · `semgrep --config p/bash` (limited) · `lynis` for host scripts · `PSScriptAnalyzer` (PowerShell).
