---
description: Run the security audit pack on this project (usage: /security-audit [triage|standard|deep|diff|llm|config] [path-or-url])
argument-hint: [mode] [target]
---
Use the `security-audit` skill. Arguments: $ARGUMENTS
Defaults: mode=standard, target=current directory, dynamic testing=OFF, scanner network=OFF.

Start by reading `security-audit/00-methodology.md`, then follow the skill's steps exactly. Use the toolkit
instead of writing report files by hand:
```bash
python3 security-audit/tooling/audit.py modules <target>
python3 security-audit/tooling/audit.py init <target> --mode <mode>
python3 security-audit/tooling/audit.py scan <target> --offline
# ...record findings with new-finding...
python3 security-audit/tooling/audit.py validate <target>
python3 security-audit/tooling/audit.py render <target>
python3 security-audit/tooling/audit.py status <target>
```
`diff` mode: also run `audit.py diff <target> --base origin/main`.
