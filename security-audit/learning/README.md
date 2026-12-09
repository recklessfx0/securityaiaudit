# Learning loop

The pack is designed to improve after every audit without modifying itself silently.

`audit.py learn` reads the report and records **proposals** in `security-audit-report/learning.json` and
`learning.md`. It can also scaffold a draft module under `security-audit-report/learning/drafts/` when the
detector found a language, framework, or ecosystem that has no module yet.

> Proposals are saved in the **report directory**, not in `security-audit/`. The pack itself never changes
> unless a human reviews the proposal and merges a pull request.

## What gets proposed

- unknown language (for example `.ex`/Elixir or `.sol`/Solidity);
- unknown framework (for example Phoenix, Symfony, React, Vue, Quasar);
- new ecosystem manifest (`mix.exs`, `pubspec.yaml`, `Package.swift`, `build.sbt`, …);
- a scanner that ran but is not in `tooling/tools.json`;
- review feedback: false positives, missed issues, better approaches, notes.

## Commands

```bash
# Extract observations from inventory.json, raw/_scan.json and the report
audit.py learn . --from-report

# Add an observation manually
audit.py learn . --framework "Phoenix" --language "Elixir" --tool "sobelow"

# Record human review feedback (JSON or text; see review-template.json)
audit.py learn . --review review.json

# List proposals
audit.py learn . --list

# Show prefilled GitHub issue URLs; does not post
audit.py learn . --report --dry-run

# Post issues only after explicit owner approval
audit.py learn . --report --yes
```

## Upstream reporting

Official repository: <https://github.com/recklessfx0/securityaiaudit>

The agent must ask the project owner before posting anything. `--report` only prints URLs; `--yes` is the
explicit consent flag and uses the GitHub CLI (`gh`) when available. If `gh` is unavailable, use the printed
URL manually. Never include secrets, customer data, or private source code in an issue.

## Turning a proposal into a pack change

1. Review the draft in `learning/drafts/`.
2. Move it to `security-audit/languages/` or `security-audit/frameworks/`.
3. Add its detection rule to `security-audit/modules.json` and the README layout list.
4. Add a seeded eval case and `expected.json` entry.
5. Run `check-pack.py`, `test_audit.py`, and `audit.py selftest`.
6. Open a pull request.
