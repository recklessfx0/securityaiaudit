---
description: Run the security audit pack on this project (usage: /security-audit [triage|standard|deep|diff|llm|config] [path-or-url])
argument-hint: [mode] [target]
---
Use the `security-audit` skill. Arguments: $ARGUMENTS
Defaults: mode=standard, target=current directory, dynamic testing=OFF, scanner network=OFF.

Read `security-audit/00-methodology.md`, `security-audit/SKILL.md`, and (for anti-bias role separation)
`security-audit/DELEGATION.md`. On Windows use `security-audit\tooling\audit.cmd` instead of `python3 ... audit.py`.

```bash
python3 security-audit/tooling/audit.py modules <target>
python3 security-audit/tooling/audit.py init <target> --mode <mode>
python3 security-audit/tooling/audit.py scan <target> --plan            # tools + playbook.json hints
# Show the owner the optional tools and ask before running them.
python3 security-audit/tooling/audit.py scan <target> --native-only     # default (no external tools)
python3 security-audit/tooling/audit.py scan <target> --run --tools <ids> # only after approval
python3 security-audit/tooling/audit.py deps <target>                   # offline; ask before --online
python3 security-audit/tooling/audit.py db <target>                     # if databases detected
# Only if owner explicitly authorises a staging URL & window:
# python3 security-audit/tooling/audit.py probe <target> --authorized-url <url> --yes
# Update coverage.json, record survivors with new-finding (+ --validation-plan) and disproved Pass B hits with reject:
python3 security-audit/tooling/audit.py coverage <target> --set <path> --status full
python3 security-audit/tooling/audit.py spotcheck <target>              # pre-final semantic check
python3 security-audit/tooling/audit.py validate <target>               # evidence gate (--strict before final)
python3 security-audit/tooling/audit.py finish <target>                 # REPORT.md, SARIF, summary, learning
python3 security-audit/tooling/audit.py learn <target> --report --dry-run # ask before posting
```

`diff` mode: also run `audit.py diff <target> --base origin/main`.
Resume an interrupted session: `audit.py status <target> --json`.
