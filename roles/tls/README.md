# fluxcapacitor.pqc — `tls` role

Hybrid post-quantum TLS 1.3 key exchange per **RFC 10024** (final Aug
10, 2026): `X25519MLKEM768` preferred, `SecP256r1MLKEM768` /
`SecP384r1MLKEM1024` supported, classical fallbacks retained
(`X25519` is always kept for ClientHello-fragmentation tolerance —
the ~1,216-byte hybrid share breaks on bad middleboxes, digest §7.2).

The role detects the OpenSSL library each TLS-terminating daemon
**actually links** (`nginx -V` + `ldd`, `ldd mod_ssl.so`, `haproxy -vv`),
removes pinned classical-only curve lists, applies hybrid group lists,
and verifies negotiated groups after every change.

## Capability matrix

| Capability | Condition | Mechanism |
|---|---|---|
| `native` | linked OpenSSL >= 3.5 | default group list already prefers `X25519MLKEM768` |
| `crypto-policies` | RHEL >=9.7 / SLES 15 SP7+ / SLE 16 | platform role owns `update-crypto-policies`; this role does **not** hand-edit managed `openssl.cnf` |
| `oqsprovider` | OpenSSL 3.0–3.4 + oqsprovider 0.12/liboqs 0.16 | experimental: requires `pqc_tls_oqsprovider` **and** `pqc_experimental`; `default` provider kept active |
| `skip` | anything else | skip-with-warning (fail only under `pqc_strict`) |

## Role variables

| Variable | Default | Meaning |
|---|---|---|
| `pqc_tls_enabled` | `true` | Domain switch |
| `pqc_tls_profile` | `pqc_profile` (`hybrid`) | `hybrid` \| `cnsa2` \| `pure` |
| `pqc_tls_groups_hybrid` | `X25519MLKEM768:X25519:prime256v1:secp384r1` | Hybrid group list |
| `pqc_tls_groups_cnsa2` | `SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768:X25519` | CNSA-2.0-aligned |
| `pqc_tls_groups_pure` | `MLKEM1024:MLKEM768` | Pure profile — needs `pqc_pure_ack: true` |
| `pqc_tls_oqsprovider` | `false` | Opt-in oqsprovider path (<3.5 only) |
| `pqc_tls_allow_tls12` | `false` | NSA-recorded TLS 1.2 + CNSA-1.0-floor exception |
| `pqc_tls_daemons` | `[]` | Restrict managed daemons (empty = all detected) |
| `pqc_tls_restart_services` | `[]` | Whitelist of daemons allowed to reload after validation |
| `pqc_tls_verify_ports` | per-daemon `443`/`465` | Local ports probed post-change |
| `pqc_tls_nginx_dropin_dir` | `/etc/nginx/conf.d` | nginx drop-in location |
| `pqc_tls_apache_dropin_dir` | `/etc/apache2/conf-enabled` | Apache drop-in (Debian layout) |

## Behavior highlights

- **Detection first.** `tasks/detect.yml` records `pqc_tls_capable` per
  daemon from linked libraries — never from `openssl version` alone.
- **nginx.** `ssl_ecdh_curve` pinned classical lines are commented out
  (backup + diff). `ssl_conf_command Groups` is written only for
  non-default orderings/profiles; `auto` is already correct on 3.5+.
- **Apache.** `SSLOpenSSLConfCmd Groups` on >=2.4.8; restart gated on
  `apachectl configtest` AND the linked-libssl check.
- **HAProxy.** `ssl-default-bind-curves`/`ssl-default-server-curves` in
  `global`; `haproxy -c -f` before reload.
- **lighttpd.** >=1.4.83 needs nothing (default already hybrid); older
  gets `ssl.openssl.ssl-conf-cmd`; GnuTLS/mbedTLS builds warn+skip.
- **Postfix.** `tls_eecdh_auto_curves` cleared when pinned.
- **System-wide.** `system_default_sect Groups` on Debian/Ubuntu/BSD;
  crypto-policies-managed `openssl.cnf` is never hand-edited.
- **Verification.** Post-change `openssl s_client -groups <first-group>
  -tls1_3 -connect 127.0.0.1:<port>` per daemon.

## Rollback

Every file mutation runs with `backup: true`; backups land next to the
edited file and under `pqc_backup_dir` for archives. To roll back:

1. Restore the timestamped `.bak`/backup file for each touched config
   (`openssl.cnf`, nginx/apache drop-ins, haproxy.cfg, lighttpd.conf).
2. Re-validate: `nginx -t`, `apachectl configtest`, `haproxy -c -f`,
   `openssl list -providers`.
3. Reload only after validation passes.
4. The `Rollback openssl.cnf on validation failure` handler documents
   the openssl.cnf restore step; invoke rollback runs with
   `pqc_tls_rollback: true` or by restoring backups manually.

Restarts are **off by default** (`pqc_tls_restart_services: []`), so a
first pass only stages config — rollback is deleting the drop-ins.

## Example

```yaml
- hosts: webservers
  vars:
    pqc_tls_restart_services: [nginx]
  roles:
    - role: fluxcapacitor.pqc.tls
```

## Known footguns (documented, not auto-fixed)

- Python `set_ecdh_curve()` pinning in application code (digest §7.1).
- TLS 1.2-only peers need `pqc_tls_allow_tls12: true` + the CNSA-1.0
  floor (P-384, AES-256-GCM, SHA-384, RSA-3072).

## License

Apache-2.0
