# 15 — Privacy & Compliance Lens (EU-oriented; informational, not legal advice)

## GDPR technical measures (Art. 5, 25, 32, 33/34)
- [ ] Data inventory: what personal data, where stored, why, retention, processors (hosting, e-mail, analytics, payment, LLM providers) + DPAs/SCCs where non-EU.
- [ ] Minimisation & purpose limitation in schemas/logs; pseudonymisation/encryption of sensitive fields; access limited by role.
- [ ] Data-subject rights implementable: export, rectify, delete (incl. backups policy, logs, vector stores, LLM memory/prompts), consent records.
- [ ] Cookie/consent: no non-essential trackers before consent; third-party scripts inventoried.
- [ ] Breach readiness: detection + 72-hour notification process.
- [ ] LLM providers: what personal data is sent, retention/training opt-out, region, prompt logging.

## Payments
Card data never touches your server unless PCI-scoped: use hosted fields/redirect (Stripe Elements, etc.). PCI DSS 4.0.1: MFA for admin access to CDE, payment-page script integrity (6.4.3/11.6.1), vulnerability management, logging.

## Product/regulatory flags to surface (do not decide legality — flag for the owner)
Age verification and regional sale restrictions for regulated goods · medical/health claims on content (herbal/health advice) · e-commerce consumer-law notices · NIS2 / EU CRA applicability · accessibility (EAA) · cookie law (ePrivacy).
Report these as "Compliance observations" separate from vulnerabilities.

## Database privacy
PII/payment/health columns, retention/deletion jobs, backups, replicas, analytics copies, dev/test anonymisation,
field-level encryption/tokenisation, and who can query the data. `audit.py db` flags sensitive columns and
design risks as candidates; see `16-databases.md` and the engine module for the full review.
