# 02 — Threat Modeling (lightweight, per top-3 assets)

Method: data-flow decomposition → STRIDE per element → abuse cases → map to tests. For privacy use LINDDUN; for AI use MITRE ATLAS + OWASP LLM/ASI.

## Steps
1. Draw (text) a DFD: external entities, processes, data stores, data flows, trust boundaries (from `inventory.md`).
2. For each flow crossing a boundary apply STRIDE:
| | Threat | Typical audit question |
|---|---|---|
| S | Spoofing | Can I act as another user/service/webhook sender? Are webhook signatures, JWT `aud/iss/alg`, mTLS verified? |
| T | Tampering | Can I change price, credits, role, IDs, hidden fields, signed-cookie contents, files in transit/at rest? |
| R | Repudiation | Are security events logged with actor+time+object, tamper-resistant? |
| I | Information disclosure | Errors, logs, debug, IDOR, listing endpoints, backups, source maps, cache, prompt/system-prompt leakage? |
| D | Denial of service | Unbounded loops/regex (ReDoS), zip bombs, huge uploads, N+1, expensive endpoints, LLM token burn (LLM10)? |
| E | Elevation | Mass assignment, role from client, missing function-level authz, deserialisation, SSTI, confused deputy via LLM tools? |
3. Abuse cases: "As a [malicious guest/user/competitor/insider/bot/compromised dependency/prompt-injector] I want to … so that …". Minimum 5 per asset.
4. Rank by (impact × likelihood × exposure). Top 10 become targeted test cases in the audit loop.
5. Re-check after findings: did any finding break an assumption in the model? Update it.

## Attacker profiles to always consider
Anonymous internet · registered low-priv user · malicious tenant · competitor scraping/abusing business logic · compromised third-party script/dependency ·
insider with CI access · malicious uploaded file · malicious web page/email/document reaching an LLM · malicious Discord member.

## Output: `threat-model.md` (use `templates/threat-model.md`).
