# 08 — Cryptography & Secrets (A04, ASVS V11/V12/V13)

## Secrets
- Scan working tree AND history: `gitleaks detect --source . --log-opts="--all"`, `trufflehog git file://. --only-verified` (never "verify" against third parties without user consent — prefer pattern-only).
- Typical hits: DB creds in `config.php`/`.env` committed, API keys (Stripe/PayPal/OpenAI/Anthropic/Discord bot tokens/SMTP), JWT secrets, SSH/PEM keys, cloud keys, `wp-config.php` salts, hardcoded admin passwords, webhook secrets in client JS, secrets in Docker `ENV`/build args/layers, CI logs.
- Policy: secrets only in env/secret manager, never in repo/images/client bundles/logs/URLs. `.env` outside webroot, perms 600. Different secrets per environment. Rotation procedure documented. Pre-commit secret scanning + CI gate + GitHub push protection.
- A leaked secret = **rotate first**, then clean history, then check usage logs.

## Crypto review checklist
| Item | Good | Finding |
|---|---|---|
| Password hash | Argon2id, bcrypt, scrypt | MD5/SHA-1/SHA-256 raw, unsalted, `crypt()` DES, reversible encryption |
| Symmetric | AES-256-GCM, ChaCha20-Poly1305, XChaCha; unique nonce per key | ECB, CBC w/o MAC (padding oracle), static IV, nonce reuse in GCM, DES/3DES/RC4 |
| Asymmetric | Ed25519, ECDSA P-256+, RSA ≥ 2048 (OAEP/PSS), X25519 | RSA < 2048, PKCS#1 v1.5 encryption, DSA-1024 |
| MAC/sign | HMAC-SHA-256+, constant-time compare (`hash_equals`, `hmac.compare_digest`, `timingSafeEqual`) | `==` on MACs/tokens, home-made signatures, MD5(secret+msg) |
| Randomness | `random_bytes`, `secrets`, `crypto.randomBytes`, `SecureRandom`, `getrandom` | `rand/mt_rand/uniqid/Math.random/random.random/java.util.Random/time()` for tokens/ids/reset codes |
| KDF | HKDF, Argon2id, scrypt | single-round hash of password |
| TLS | 1.2/1.3, modern AEAD suites, valid certs, HSTS | `verify=False`, `CURLOPT_SSL_VERIFYPEER=0`, `rejectUnauthorized:false`, `InsecureSkipVerify`, `TrustAll` managers, TLS 1.0/1.1, mixed content |
| Key mgmt | KMS/HSM/secret store, rotation, separation | key next to ciphertext, key in repo, one key for everything |
| Cookies/tokens | signed + encrypted (AEAD) with server secret | client-controlled serialised blobs |
| PQ readiness (info) | inventory long-lived confidentiality data; prefer libs with hybrid ML-KEM TLS groups when available | — |

## Grep starters
`md5(|sha1(|crypt(|mcrypt_|openssl_encrypt.*ecb|MCRYPT|DES|RC4|rand(|mt_rand(|uniqid(|Math.random|random.random|verify=False|VERIFYPEER|rejectUnauthorized|InsecureSkipVerify|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|xox[bap]-|ghp_|sk_live_|AIza|-----BEGIN`
