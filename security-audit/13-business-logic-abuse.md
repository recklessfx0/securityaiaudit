# 13 — Business Logic & Abuse Resistance (A06, API6, ASVS V2)

Scanners cannot find these. Think like a competitor, a spammer, a fraudster. Applies to: shops/checkout, credits/budgets, referral/affiliate, link/backlink exchanges, marketplaces, voting/ratings, coupons, free trials, invites, quotas, gaming/leaderboards, comment/blog systems.

## Method
1. Write the **intended workflow** as a state machine (states, allowed transitions, who triggers, what is checked).
2. Attack each edge: skip a step, repeat a step, reorder, replay, run in parallel, run with another user's object, run with negative/zero/huge/float/NaN values, change currency/units/locale, alter hidden fields, use expired/cancelled objects.
3. For every **value-bearing counter** (credits, balance, stock, points, invites, quota): is the update atomic, bounded (≥0), idempotent, and audited?

## Checklist
- [ ] Price, quantity, discount, shipping, currency computed **server-side** from DB, never from client fields; negative/zero/overflow rejected; rounding rules (use integer minor units).
- [ ] Payment webhooks: signature verified, replay-safe, idempotent, amount+currency+order id cross-checked; order fulfilled only after verified paid status; refund/chargeback paths reverse benefits.
- [ ] Race conditions: coupon/credit/vote/claim endpoints use DB-level atomic ops, unique constraints, row locks; test with 20 parallel requests.
- [ ] Self-dealing / sybil: reciprocal exchanges, self-referral, multi-account farming, fake traffic/clicks, link-farm spam → device/IP/behaviour heuristics, email verification, per-user caps, manual review thresholds, audit trail.
- [ ] Rate limits & velocity controls on signup, login, reset, invite, search, submit, contact, comment, API key creation; CAPTCHA/proof-of-work on anonymous write endpoints; honeypots.
- [ ] Enumeration/scraping: sequential IDs, unauthenticated listing/export, search oracles, user lookup by email/username.
- [ ] State machine enforced server-side (cannot approve own submission, cannot mark paid, cannot jump to `completed`).
- [ ] Content abuse: user-submitted URLs/HTML (spam, phishing, SEO injection, malicious redirects), moderation queue, `rel="nofollow ugc"`, URL safety checks, stored XSS in titles/descriptions/anchor text.
- [ ] Admin/staff abuse resistance: dual control for money/credit grants, immutable audit log.
- [ ] Time handling: timezone/DST, expiry comparisons in UTC, trial resets, clock-skew in tokens.
- [ ] Soft delete / re-registration bypass of bans or limits; email normalisation (`+tag`, dots, case, Unicode) for duplicate accounts.
- [ ] Age/legal gating & region restrictions enforced server-side where required by the product (e.g. regulated goods): verify enforcement is not client-only.
