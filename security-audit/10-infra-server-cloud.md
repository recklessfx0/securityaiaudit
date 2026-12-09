# 10 — Server, Web Server, Hosting & Cloud hardening (A02)

Run read-only checks; recommend changes, do not apply on production without explicit approval.

## Linux host (Ubuntu/OVH or similar) — CIS Benchmark aligned
```bash
lynis audit system --quick           # overall hardening index
ss -tulpn; ufw status verbose || nft list ruleset   # exposed ports / firewall (default deny inbound)
sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|pubkeyauth|allowusers|x11|maxauthtries|kexalgorithms|ciphers'
find / -xdev -perm -4000 -type f 2>/dev/null; find /var/www -perm -o+w -type f 2>/dev/null | head    # SUID, world-writable
systemctl list-unit-files --state=enabled; apt list --upgradable 2>/dev/null | head; unattended-upgrades --dry-run 2>&1 | head
cat /etc/passwd | awk -F: '$3==0'; last -n 20; fail2ban-client status 2>/dev/null
```
Check: SSH keys only, root login off, non-default port optional (not a control), fail2ban/CrowdSec, unattended security updates, auditd, time sync, separate users per site, `umask`, swap/tmp noexec, backups encrypted + restore-tested + off-host, no DB ports public (3306/5432/6379/27017/11211/9200).

## Nginx / Apache / PHP-FPM
- TLS: Mozilla "intermediate" or "modern" profile, OCSP stapling, HSTS preload only if ready, `ssl_protocols TLSv1.2 TLSv1.3`. Test: `testssl.sh --severity MEDIUM https://host` (own host).
- `server_tokens off` / `ServerTokens Prod`, block dotfiles (`location ~ /\.(?!well-known)`), deny `.git`, `.env`, `composer.*`, `*.sql|bak|log|ini`, no autoindex, request-size & timeouts (slowloris), rate-limit zones for login/search/API, `client_max_body_size` sane.
- PHP: `expose_php=Off`, `display_errors=Off`, `open_basedir`, `disable_functions` (exec, shell_exec, system, passthru, popen, proc_open, show_source), `allow_url_include=Off`, `session.cookie_*` flags, `upload_tmp_dir` outside webroot, `opcache.validate_timestamps` policy, uploads dir: `php_flag engine off`/deny `.php`.
- Per-site isolation (separate FPM pools/users), no shared writable code dirs.

## cPanel / Plesk / shared hosting
- Panel behind 2FA, IP-restricted where possible; auto-updates; ModSecurity+OWASP CRS in blocking mode (tuned); CageFS/CloudLinux isolation; `.htaccess` hardening (deny dotfiles, no indexes, disable XML-RPC if unused); remove stale accounts/sub-domains/test installs; check cron jobs & `.htaccess` for injected redirects (malware indicator); backup copies not in webroot; File Manager perms 644/755.

## Databases & caches
Bind to localhost/private net, strong unique creds, per-app users with least privilege (no `FILE`, `SUPER`, no `GRANT`), TLS on remote, Redis `requirepass`/ACL + not public, Elasticsearch auth on, backups encrypted, slow-query/audit logging, no default `root` remote.

## Containers/Kubernetes
Non-root, read-only rootfs, drop ALL caps, no privileged/hostPath/docker.sock, resource limits, NetworkPolicies default-deny, secrets via external store, PodSecurity `restricted`, image signing/admission control, RBAC least-priv, no `cluster-admin` bindings to workloads, etcd/kubelet not exposed.

## Cloud (AWS/GCP/Azure/OVH object storage)
Public buckets, over-broad IAM (`*:*`), long-lived keys, metadata service v1 (require IMDSv2), security groups 0.0.0.0/0 on admin ports, unencrypted volumes/snapshots, logging disabled (CloudTrail etc.), no MFA on root. Tools: `prowler`, `scoutsuite`, `checkov`, `trivy config`.

## Web headers quick test (own host only)
`curl -sI https://host | grep -Ei 'strict-transport|content-security|x-frame|x-content-type|referrer|permissions-policy|server|x-powered'` · `nuclei -u https://host -severity medium,high,critical -rl 5` (authorised only, rate-limited).

## DNS / email (domain-level)
SPF/DKIM/DMARC (p=quarantine/reject), CAA records, no dangling CNAMEs (subdomain takeover), DNSSEC optional, registrar lock + 2FA, expiry monitoring.

## Database infrastructure
The database is a server and a cloud asset: private network/security group, no public port, TLS, auth,
least-privilege roles, encryption/backups, monitoring and patch level. Review engine-specific configuration in
`16-databases.md` and `databases/<engine>.md`; do not treat “managed service” as automatically safe.
