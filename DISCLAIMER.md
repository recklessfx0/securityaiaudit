# Disclaimer and responsible use

**This is not legal advice. Read this before using the project.**

## 1. Authorisation is mandatory

Use this project only on systems, applications, repositories, infrastructure, and data that you own or have
explicit, documented permission to test. “Publicly accessible” does not mean “authorised”. Unauthorised
security testing can violate computer-misuse laws, contracts, privacy laws, and terms of service.

If you are unsure whether you are authorised, stop and ask the system owner in writing. The project
maintainers cannot grant you permission to test anything.

## 2. AI output can be wrong

This is an AI-assisted review aid, not a certified scanner. An LLM can:

- miss a vulnerability;
- report a false positive;
- misjudge exploitability or severity;
- invent a file, line, package version, CVE, or tool result;
- misunderstand framework behaviour or business context.

The included validator catches some mechanical problems (missing or out-of-range evidence, malformed IDs,
unredacted secrets, stale reports), but it **cannot prove that a security judgment is correct**. Verify every
finding against the code and, where possible, reproduce it in a safe environment before acting on it.

## 3. Not professional advice

Nothing in this repository is legal, compliance, audit, financial, or professional security advice. A report
from this project is not a penetration test, an assurance opinion, a certification, or evidence of compliance
with GDPR, PCI DSS, NIS2, the EU Cyber Resilience Act, ISO 27001, SOC 2, or any other standard. For
high-risk, regulated, payment, health, or safety-critical systems, engage a qualified human security
professional.

## 4. No warranty

The software and documentation are provided **“as is”**, without warranty of any kind, express or implied,
including but not limited to warranties of merchantability, fitness for a particular purpose, title, and
non-infringement. You use the project at your own risk.

## 5. Limitation of liability

To the maximum extent permitted by applicable law, the authors, maintainers, and contributors are not liable
for any claim, damage, loss, cost, or expense — including direct, indirect, incidental, special, consequential,
exemplary, or punitive damages, lost profits, lost data, business interruption, regulatory fines, or legal
fees — arising from or connected with the use of, inability to use, or misuse of this project, even if advised
of the possibility.

## 6. Third-party tools and services

The toolkit can invoke third-party scanners that you install. Those tools have their own licences, behaviour,
network access, and security properties. The project does not bundle, audit, or warrant them. You are
responsible for reviewing what a scanner does and for complying with its terms. The default scan mode is
offline; network access requires an explicit opt-in.

## 7. Secrets and sensitive data

Reports can contain sensitive information. Redact secrets before sharing a report. The project redacts
secret-looking matches to first 4 + last 2 characters in the output it controls, but no redaction is perfect.
Do not put live credentials, customer data, private source code, or regulated data into a public issue, pull
request, or AI service.

## 8. No weaponised exploitation

Do not use this project to build malware, evasion tooling, denial-of-service attacks, credential-stuffing
campaigns, persistence, lateral movement, or data exfiltration. Proof-of-concept material should be the
smallest harmless demonstration needed to prove a fix.

## 9. Reporting problems with this project

If you find a security problem in the toolkit or pack itself, please report it privately as described in
[SECURITY.md](SECURITY.md). Do not test third-party systems to demonstrate it.

## 10. Acceptance

By using, copying, modifying, or distributing this project, you acknowledge that you have read this
disclaimer, that you have authority to test the target, and that you accept the risks above.
