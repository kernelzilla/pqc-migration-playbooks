# kernelzilla.pqc — `tls` role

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

## Daemon support matrix

The role probes **33 daemons** in `tasks/detect.yml`. 22 link OpenSSL
directly (probed via `command -v` + `ldd` on the binary/module) and get
per-daemon config tasks plus `s_client` verification on the ports in
`pqc_tls_verify_ports`. 11 run their TLS in a non-OpenSSL runtime and
are **detection-only** (`runtime_floor` findings — see below).

| Daemon | Detected via | Capability path | What the role configures | Restart gate (handler) |
|---|---|---|---|---|
| nginx | `nginx -V` + `ldd` | native / crypto-policies / oqsprovider | comments pinned `ssl_ecdh_curve`; `ssl_conf_command Groups` drop-in only for non-default orderings | `nginx -t` → reload |
| apache | `apache2/httpd -v` + `ldd mod_ssl.so` | native / crypto-policies / oqsprovider | `SSLOpenSSLConfCmd Groups` drop-in (>=2.4.8) | `apachectl configtest` → reload |
| haproxy | `haproxy -vv` | native / crypto-policies / oqsprovider | `ssl-default-bind-curves` / `ssl-default-server-curves` in `global` | `haproxy -c -f` → reload |
| lighttpd | `lighttpd -v` + `ldd` | native / crypto-policies / oqsprovider | nothing on >=1.4.83 (default already hybrid); `ssl.openssl.ssl-conf-cmd` below | `lighttpd -t` → reload |
| postfix | `postconf` + `ldd` | native / crypto-policies / oqsprovider | clears pinned `tls_eecdh_auto_curves` (audit) | `postfix check` → reload |
| postgres | `postgres --version` + `ldd` | native / crypto-policies / oqsprovider | `ssl_min_protocol_version`/`ssl_groups` drop-in | `pg_ctl reload` → reload |
| mysql | `mysqld --version` + `ldd` | native / crypto-policies / oqsprovider | `tls_version` floor + cipher-suite cnf drop-in | `mysqld --validate-config` → reload |
| mariadb | `mariadbd --version` + `ldd` | native / crypto-policies / oqsprovider | `tls_version` floor + cipher-suite cnf drop-in | `mariadbd --validate-config` → reload |
| redis | `redis-server --version` + `ldd` | native / crypto-policies / oqsprovider | `tls-protocols`/`tls-port` config floor | restart (no config validator) |
| mongodb | `mongod --version` + `ldd` | native / crypto-policies / oqsprovider | `net.tls` floor in mongod.conf | restart (no config validator) |
| memcached | `memcached -V` + `ldd` | native / crypto-policies / oqsprovider | `ssl_version`/`-o extended` TLS flags | restart (no config validator) |
| rabbitmq | `rabbitmq-server` + `ldd beam.smp` | native / crypto-policies / oqsprovider | `ssl_options` versions floor in rabbitmq.conf | restart (no config validator) |
| mosquitto | `mosquitto -h` + `ldd` | native / crypto-policies / oqsprovider | `tls_version tlsv1.3` drop-in | `mosquitto -t` → reload |
| dovecot | `dovecot --version` + `ldd` | native / crypto-policies / oqsprovider | `99-pqc.conf` drop-in: `ssl_min_protocol = TLSv1.3` + `ssl_curve_list` (>=2.3.18); `ssl=no`/`ssl=yes` audit findings | `doveconf -n` → reload |
| exim | `exim4/exim -bV` + `ldd` | native / crypto-policies / oqsprovider | `openssl_options`/`tls_require_ciphers` floor | `exim -bV` → reload |
| slapd | `slapd -VV` + `ldd` | native / crypto-policies / oqsprovider | `TLSProtocolMin`/`olcTLSProtocolMin` floor | `slaptest -u` → restart |
| squid | `squid -v` + `ldd` | native / crypto-policies / oqsprovider | `tls-min-version` on `https_port` + `tls_outgoing_options min-version` (Squid >=4); legacy `sslproxy_*`/`sslversion=` cleanup; `ssl_bump` audited, never enabled | `squid -k parse` → reload |
| vsftpd | `vsftpd -v` + `ldd` | native / crypto-policies / oqsprovider | `ssl_tlsv1_3`/`ssl_ciphers` floor | restart (no config validator) |
| proftpd | `proftpd -V` + `ldd` | native / crypto-policies / oqsprovider | `TLSProtocol TLSv1.3` in tls.conf | `proftpd -t` → restart |
| pure_ftpd | `pure-ftpd -v` + `ldd` | native / crypto-policies / oqsprovider | `TLSCipherSuite`/TLS flag floor | restart (no config validator) |
| stunnel | `stunnel -version` + `ldd` | native / crypto-policies / oqsprovider | `sslVersionMin = TLSv1.3` + options floor | restart (no config validator) |
| unbound | `unbound -V` + `ldd` | native / crypto-policies / oqsprovider | DoT listener (`ssl-port: 853`) + upstream TLS floor | `unbound-checkconf` → reload |
| elasticsearch | dir/binary → `runtime:jvm` | runtime_floor | **nothing** — `runtime_floor` finding | none (never restarted) |
| kafka | dir/script → `runtime:jvm` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| zookeeper | dir/script → `runtime:jvm` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| etcd | `etcd` → `runtime:go` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| prometheus | `prometheus` → `runtime:go` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| grafana | `grafana-server`/`grafana` → `runtime:go` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| caddy | `caddy` → `runtime:go` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| traefik | `traefik` → `runtime:go` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| envoy | `envoy` → `runtime:boringssl` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| dirsrv (389 DS) | `dirsrv` → `runtime:nss` | runtime_floor | **nothing** — `runtime_floor` finding | none |
| rsyslog | `rsyslogd -v` → `runtime:gnutls` | runtime_floor | **nothing** — `runtime_floor` finding | none |

### Runtime-floor daemons

Daemons whose TLS does **not** route through system OpenSSL — JVM
(JSSE) daemons like elasticsearch/kafka/zookeeper, Go `crypto/tls`
daemons like etcd/prometheus/grafana/caddy/traefik, NSS (389 DS),
BoringSSL (envoy) and GnuTLS (rsyslog `gtls`) — cannot inherit
`openssl.cnf` group lists or crypto-policies PQC settings. The role
detects them via a `runtime:<stack>` marker, classifies them
`runtime_floor`, and records a finding with remediation guidance
(TLS 1.3 + P-384 CNSA-1.0 floor inside the daemon's own runtime;
PQC arrives with their upstream TLS library). **No config writes, no
restarts** — detection and findings only. Whitelist them out via
`pqc_tls_daemons` if the findings are noise in your report.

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
| `pqc_tls_verify_ports` | 22-daemon port map | Local TLS ports probed post-change (`s_client -tls1_3`) |
| `pqc_tls_runtime_daemons` | 11-daemon list | Non-OpenSSL runtimes → `runtime_floor` findings, never configured |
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
    - role: kernelzilla.pqc.tls
```

## Known footguns (documented, not auto-fixed)

- Python `set_ecdh_curve()` pinning in application code (digest §7.1).
- TLS 1.2-only peers need `pqc_tls_allow_tls12: true` + the CNSA-1.0
  floor (P-384, AES-256-GCM, SHA-384, RSA-3072).

## License

Apache-2.0
