# Threat Model — <system>

## Scope & assets
| Asset | Why it matters | Owner |
|---|---|---|

## Data-flow diagram (text)
```
[User/Browser] --HTTPS--> [Nginx] --FastCGI--> [App] --SQL--> [DB]
                                         \--HTTPS--> [3rd-party API / LLM provider]
(trust boundaries marked with ||)
```

## STRIDE table
| Element / flow | S | T | R | I | D | E | Notes / mitigations present |
|---|---|---|---|---|---|---|---|

## Abuse cases (≥5 per top asset)
| # | Actor | Goal | Path | Likelihood | Impact | Test / finding id |
|---|---|---|---|---|---|---|

## Assumptions & open questions
