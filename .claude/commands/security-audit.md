---
description: Run the security audit pack on this project (usage: /security-audit [triage|standard|deep|diff|llm|config] [path-or-url])
argument-hint: [mode] [target]
---
Use the `security-audit` skill. Arguments: $ARGUMENTS
Defaults: mode=standard, target=current directory, dynamic testing=OFF, scanner network=OFF.

The canonical runbook is `security-audit/SKILL.md`; read it after `00-methodology.md`.

```bash
python3 security-audit/tooling/audit.py modules <target>
python3 security-audit/tooling/audit.py init <target> --mode <mode>
python3 security-audit/tooling/audit.py scan <target> --plan
# Show the owner the optional tools and ask before running them.
python3 security-audit/tooling/audit.py scan <target> --native-only      # if no approval
python3 security-audit/tooling/audit.py scan <target> --run --tools <ids> # only after approval
# ...record findings with new-finding...
python3 security-audit/tooling/audit.py validate <target>
python3 security-audit/tooling/audit.py finish <target>                  # report + summary + learning
python3 security-audit/tooling/audit.py learn <target> --report --dry-run # ask before posting
```
`diff` mode: also run `audit.py diff <target> --base origin/main`.
