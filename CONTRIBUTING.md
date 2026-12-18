# Contributing

Thanks for helping improve `securityaiaudit`. This project is intentionally open: anyone can use, fork, and
change it under the MIT licence. Contributions of modules, language/framework cards, scanner integrations,
eval cases, documentation, and bug fixes are welcome.

## Ground rules

- Be respectful. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Only contribute content you have the right to share. No customer code, real secrets, private data, or
  proprietary material.
- No weaponised exploits, malware, evasion tooling, DoS payloads, or instructions for attacking third-party
  systems.
- Treat the pack's deliberately vulnerable eval files as fixtures; keep them fake and clearly separated.
- Keep the project dependency-free: `audit.py` must remain Python 3.8+ standard library only.
- `audit.py` is a thin entry point; the code lives in `security-audit/tooling/audit_lib/`, one file per topic
  (`scan.py`, `validate.py`, `render.py`, `probe.py`, ...). The parts share one namespace (see
  `audit_lib/__init__.py`), so add code to the part that fits its topic, define each name in one part only
  (`check-pack.py` checks this), and register a new part in `PARTS` in the order it needs to load.

## Development setup

```bash
git clone https://github.com/recklessfx0/securityaiaudit.git
cd securityaiaudit
python3 security-audit/tooling/check-pack.py
python3 security-audit/tooling/test_audit.py
python3 security-audit/tooling/audit.py selftest
```

CI runs the tests on Linux and Windows. Run the same commands before opening a pull request.

## What to contribute

### A language or framework module

1. Add `security-audit/languages/<name>.md` or `security-audit/frameworks/<name>.md`.
2. Follow the structure: sources → sinks → high-yield patterns → framework-specific bypasses → tools.
3. Add a matching entry to `security-audit/modules.json` with its detection markers (`ext_any`, `files_any`,
   `dirs_any`, `contains`, or a framework `match` expression).
4. Add the filename to the appropriate `languages/` or `frameworks/` line in `README.md`.
5. Run `check-pack.py`; it verifies the index and README lists.

### A cross-cutting rule or module

1. Add the Markdown module.
2. Add a `rules` entry (or `always` / `finish` / `conditional`) to `modules.json`.
3. Explain the detection logic in the module and in `modules.json`'s `why` field.
4. If it changes what a normal audit loads, update the table in `SKILL.md`.

### A new eval case

The eval suite is how we know the auditor works.

1. Add a small, fake, deliberately vulnerable file under `security-audit/evals/seeded/`.
2. Add a `must_find`, `bonus`, or trap entry to `security-audit/evals/expected.json`.
3. Do **not** put hint comments (`// SQLi here`, `CWE-89`, `vulnerable`) in seeded files. There is a
   hint-detection check in `check-pack.py`.
4. For a false-positive trap, add the file to `traps_must_not_be_reported_as_vulnerable`.
5. Run `score.py` against a sample `findings.json` and confirm the new case is reachable.

### A scanner integration

- Prefer tools with SARIF or JSON output.
- Add it to `audit.py` (`tool_specs`) and, if practical, `run-scanners.sh`.
- Never install the tool automatically.
- Mark network use explicitly and skip it in offline mode.
- Redact or filter secret output; never print full secrets.
- Exclude the pack, reports, and agent-tooling directories from target scans.

### A tool catalog entry

Add the tool to `security-audit/tooling/tools.json` only if it is genuinely useful, cross-platform or clearly
platform-scoped, and can be run read-only or with a clear network/active warning. Include:

- `platforms` (Windows/Linux/macOS actually supported);
- `install` hints for each platform (never auto-install);
- `risk` (`read-only`, `network`, or `active`) and `network`;
- a safe example command;
- upstream URL and the modules it supports.

If the tool is wired into `audit.py scan`, set `auto: true` and add the implementation. Otherwise leave it
manual. Update `security-audit/tooling/tools.md` if the category guidance changes.

### The learning loop

`security-audit/learning/` holds the proposal/module/review templates. `audit.py learn` writes proposals into
the **report directory**, never into the pack. Improve the templates if you find a better structure, and make
sure `check-pack.py` validates anything new you reference.

### Documentation

Typos, clearer examples, translations, and workflow improvements are welcome. Keep the README accurate:
installation paths, command names, and output filenames are part of the contract.

## Pull request checklist

- [ ] The change is focused and explained.
- [ ] `python3 security-audit/tooling/check-pack.py` passes.
- [ ] `python3 security-audit/tooling/test_audit.py` passes.
- [ ] New modules are registered in `modules.json` and listed in `README.md`.
- [ ] New tools are registered in `tools.json`; auto tools have a working implementation.
- [ ] New eval cases have an `expected.json` entry and no hint comments.
- [ ] `security-audit/SKILL.md` and the harness adapters still point to the same workflow.
- [ ] No real secrets, private data, or third-party proprietary code.
- [ ] Docs and examples are updated if the CLI or output contract changed.
- [ ] Shell scripts keep LF line endings.

## Commit messages

Use a short imperative subject, for example:

```text
Add Go framework card for Gin
Fix gitleaks output filtering for absolute paths
Document Windows audit.cmd launcher
```

## Licence

By contributing, you agree that your contribution is licensed under the project's [MIT License](LICENSE).
You retain copyright in your contribution.
