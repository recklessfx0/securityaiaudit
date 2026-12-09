## What changed

<!-- Describe the change and the problem it solves. -->

## How I verified it

- [ ] `python3 security-audit/tooling/check-pack.py`
- [ ] `python3 security-audit/tooling/test_audit.py`
- [ ] `python3 security-audit/tooling/audit.py selftest`
- [ ] Manual check of the affected command or report output

## Checklist

- [ ] New modules are registered in `security-audit/modules.json` and listed in `README.md`.
- [ ] New eval cases have an `expected.json` entry and no hint comments.
- [ ] No real secrets, customer data, or private source code.
- [ ] No weaponised exploit or third-party attack instructions.
- [ ] Shell scripts keep LF line endings.
- [ ] Documentation is updated if the CLI or output contract changed.

## Notes for reviewers

<!-- Anything that needs special attention, or a safe reproduction. -->
