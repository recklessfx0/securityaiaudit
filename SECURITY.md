# Security policy

## Scope

This policy covers the `securityaiaudit` toolkit and pack itself: `audit.py`, `check-pack.py`,
`run-scanners.sh`, installers, templates, and the Markdown modules. It does not authorise testing of any
third-party system.

## Reporting a vulnerability in this project

Please do **not** open a public issue for a security problem in the toolkit or pack. Use GitHub's private
vulnerability reporting:

**https://github.com/recklessfx0/securityaiaudit/security/advisories/new**

Include:

- affected file/version/commit;
- a minimal reproduction (no real secrets or customer data);
- impact and preconditions;
- suggested fix, if you have one.

If private reporting is unavailable, open a public issue that describes the class of problem without
publishing an exploit and ask the maintainer to move it to a private channel.

## What to expect

This is a community project maintained on a best-effort basis. We will acknowledge a report when we can,
investigate, and coordinate a fix and disclosure. No response-time guarantee is offered.

## Good-faith research

Do not access, modify, or exfiltrate data that is not yours. Do not run denial-of-service tests against the
project's infrastructure. Stop as soon as you have a harmless proof of the issue.

For problems in an audited target, contact that target's owner, not this project.

## Supported versions

The `main` branch is supported. Tagged releases receive fixes when practical; older releases may not.
