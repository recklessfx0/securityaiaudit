# F-### — <short title, root cause first>

> `audit.py render` generates this file from `findings.json`. Prefer recording the finding with
> `audit.py new-finding ...` and editing the JSON; use this template only for manual work.
> Keep one finding per root cause and list every instance under **Locations**.

| Field | Value |
|---|---|
| Severity / Priority | Critical·High·Medium·Low·Info — **P0–P3** |
| CVSS v4.0 | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` → **x.x** (adjust and justify) |
| Status | Confirmed · Probable · Possible |
| Confidence | High · Medium · Low |
| CWE | CWE-### |
| OWASP Top 10:2025 | A0x |
| ASVS 5.0 | V#.#.# (chapter if the exact id is unknown — never invent one) |
| API / LLM / ASI id | (if relevant) |
| Component | module / route / file |
| Exposure | internet · authenticated · admin · internal · local |
| Locations | `path/file.ext:LINE` (symbol), every instance |

## Summary
One or two sentences an owner understands: who can do what to which asset.

## Evidence
- **Source → propagation → sink trace**:
  1. `file:line` — attacker-controlled input enters (`$_GET['id']`)
  2. `file:line` — propagation / missing check
  3. `file:line` — sink (`$db->query("... $id")`)
- **Preconditions**: auth level, config, feature flag, network position.
- **Tool evidence**: tool, rule id, version, raw output path.
- **Refutation attempted**: what was checked that could have made this non-exploitable, and why it does not (framework escaping? auth middleware? config? type coercion? dead code?).

## Impact
Concrete: data/actions an attacker gains; scale; chained scenarios. Affected assets.

## Proof of concept (minimal, safe — or "static analysis only, not executed")
```
<request / snippet / unit test that demonstrates it, with canary values; redact secrets to first4...last2>
```

## Fix
Minimal patch (diff) plus the systemic fix:
```diff
- vulnerable line
+ fixed line
```
**Regression test**: the test that would have caught this.
**Defence in depth**: optional extra layer (not a substitute for the fix).

## References
CWE / OWASP cheat sheet / vendor advisory (only ones you are sure exist).
