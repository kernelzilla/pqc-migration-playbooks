---
name: 20-tls
order: 20
depends_on: [00-shared-context]
delivers: [roles/tls/, playbooks/tls.yml, scripts/verify-tls.sh]
---
# TLS hybrid post-quantum key exchange (RFC 10024)

## Objective

Build the repo's TLS capability: detect the OpenSSL library each TLS-terminating
daemon actually links, enable hybrid post-quantum key-exchange groups per
RFC 10024 (default: `X25519MLKEM768` preferred, classical fallbacks retained),
enforce TLS 1.3 for hybrids, remove pinned classical-only curve lists and weak
curves/deprecated DH groups, and verify negotiated groups after every change —
all non-disruptively, idempotently, and check-mode safe.

This prompt assumes `00-shared-context.md` is prepended to you: apply its
shared rules (variable prefix `pqc_`, tags, OS matrix, idempotency, backups,
skip-with-warning semantics) rather than restating them here.

## Context and facts

Authoritative source: `docs/pqc-research-digest.md` — read it before writing
anything and treat it as the fact baseline. Key facts for this task:

- **RFC 10024** (final Aug 10, 2026) standardizes hybrid TLS 1.3 groups:
  `X25519MLKEM768` (recommended; codepoint 0x11EC), `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024` (the CNSA 2.0-aligned pair).
- **OpenSSL ≥3.5** (Apr 8, 2025) ships ML-KEM/ML-DSA/SLH-DSA in the default
  provider; its default TLS 1.3 group list already prefers `X25519MLKEM768`,
  and clients send X25519MLKEM768+X25519 key shares by default. Group-list
  tuple syntax: `*` = multi-share, `/` = prefer-via-HRR. Pure-ML-KEM groups
  `MLKEM512/768/1024` are also usable in 3.5 (draft-ietf-tls-mlkem,
  IESG-approved, Informational "N" marking — not the recommended default).
- **oqsprovider 0.12.0 + liboqs 0.16.0** provides hybrid TLS groups and
  composite certs on OpenSSL ≥3.0; on 3.5+ it is only needed for composite
  certificates (out of scope here — see PKI prompt). It is the fallback path
  on distros still on OpenSSL 3.0/3.1/3.2 (Ubuntu 24.04, Debian 12,
  RHEL 9 ≤9.6, SLES 15 SP6, FreeBSD 14.x, NetBSD 10.x). Debian/Ubuntu have
  NO liboqs/oqsprovider packages — source build only. FreeBSD has
  `security/openssl-oqsprovider`; NetBSD has pkgsrc `oqs-provider` 0.10.0.
- **The linked library is what matters**, not `openssl version`: nginx may
  link a different libssl than the CLI. Detect via `nginx -V` (compile
  options), `ldd`/`objdump` on `mod_ssl.so`/`libnginx-mod-http-*.so`,
  `haproxy -vv`. Adding PQ groups while linked to OpenSSL <3.5 passes
  configtest but fails at service start — gate restarts on the *linked*
  version.
- **Pinned curve lists silently kill PQC** (digest §7.1): `ssl_ecdh_curve
  X25519:prime256v1`, Postfix `tls_eecdh_auto_curves`, hardening-guide
  `ssl.openssl.ssl-conf-cmd`/`SSLOpenSSLConfCmd` lines that list only
  classical curves. On nginx ≥1.11 the default `ssl_ecdh_curve auto` already
  passes OpenSSL's PQC-preferring list through — never emit a pinned
  classical-only curve list; only set `ssl_conf_command Groups` (nginx
  ≥1.19.4) when the profile requires a non-default ordering.
- **ClientHello fragmentation** (digest §7.2): the X25519MLKEM768 share is
  ~1,216 B, so the ClientHello spans multiple TCP segments; broken
  middleboxes and single-read servers drop it. ALWAYS keep `X25519` in the
  group list and expose a documented knob to de-prioritize hybrids per-host.
- **TLS 1.3 is required** for hybrid groups (NSA CSA PP-26-4956 action 2):
  move to TLS 1.3 with RFC 10024 profiles; remove weaker EC curves and
  deprecated DH groups (ffdhe2048 etc. where practical). TLS 1.2 is allowed
  only as a documented exception variable (`pqc_tls_allow_tls12`), per the
  NSA "TLS 1.2 + CNSA 1.0 recorded as an exception" clause.
- **Classical fallback floor is 384-bit minimum** (digest §7.8): where
  RFC 10024 groups cannot be used at all — TLS 1.2 exception paths,
  pre-3.5 libraries without oqsprovider — require ECDHE-P384
  (`secp384r1`), ECDSA-P384 or RSA-3072 signatures, AES-256-GCM, SHA-384.
  Never leave P-256/EdDSA-only or smaller fallbacks; OpenSSH upstream
  moved `ssh-keygen` to ECDSA NIST P-384 defaults for the same reason
  (commit 5b63da24d393ec5f08ec4371e09b692fc86587a8, Dec 3, 2026).
- **RHEL/EL and SLES use crypto-policies**, not hand-edited openssl.cnf:
  `update-crypto-policies --set DEFAULT:PQ` on RHEL 9.7+/9.8; RHEL 10.1+ has
  PQC on in ALL policies (`DEFAULT:NO-PQ` disables, `TEST-PQ` = pure ML-KEM);
  RHEL 10.0 needs `crypto-policies-pq-preview` + `DEFAULT:TEST-PQ`;
  SLES 15 SP7 gains TLS ML-KEM via crypto-policies update
  (SUSE-RU-2026:4110-1); SLES 16 defaults on. Do not fight the managed
  openssl.cnf — use the OS-appropriate mechanism and mark openssl.cnf
  edits as Debian/Ubuntu/BSD-only where applicable.
- **Distro baseline** (digest §6): TLS PQC default-on in base packages on
  Ubuntu 25.10/26.04, Debian 13/14, RHEL 10.1+, SLES 16/openSUSE, FreeBSD 15,
  NetBSD 11. Not natively available on OpenSSL 3.0/3.1/3.2 distros without
  oqsprovider (or source builds).
- **Daemon specifics**: Apache `SSLOpenSSLConfCmd Groups` works on ≥2.4.8
  (mod_ssl links its own libssl — `ldd` it); HAProxy uses
  `ssl-default-bind-curves`/`ssl-default-server-curves` in `global`;
  lighttpd ≥1.4.83 includes X25519MLKEM768 in defaults (else
  `ssl.openssl.ssl-conf-cmd = ("Groups" => "...")`; GnuTLS/mbedTLS builds
  can't).
- **Verification** (digest §8): `openssl s_client -groups X25519MLKEM768
  -tls1_3 -connect host:443` → "Negotiated TLS1.3 group: X25519MLKEM768";
  `openssl list -tls-groups -tls1_3`, `openssl list -kem-algorithms`;
  testssl.sh ≥3.2.3 flags missing PQ KEMs.

## Deliverables

1. `roles/tls/` — complete standalone role:
   - `tasks/main.yml` plus task includes per concern (`detect.yml`,
     `openssl.yml`, `nginx.yml`, `apache.yml`, `haproxy.yml`, `lighttpd.yml`,
     `system.yml` or equivalent structure — builder's choice, but detection
     MUST run first).
   - `defaults/main.yml` with every variable below defaulted and documented.
   - `handlers/main.yml` — restart/reload handlers gated on validation.
   - `templates/` — openssl.cnf drop-in/system_default_sect template, nginx
     conf.d drop-in, apache conf drop-in, haproxy global snippet guidance,
     lighttpd drop-in. Prefer drop-in dirs over editing vendor files.
   - `meta/main.yml`, `molecule/` scenario, `README.md` with a `Rollback`
     section (per AGENTS.md conventions).
   - OS-matrix vars (`vars/` keyed on `ansible_distribution` +
     `ansible_distribution_major_version` + `ansible_os_family`) capturing
     the OpenSSL version each target ships and the correct mechanism
     (native 3.5+ / crypto-policies / oqsprovider / unsupported-skip).
2. `playbooks/tls.yml` — applies `roles/tls` to a `pqc_tls` (or `all`) host
   group, tagged `tls`, `verify`, `pure_pqc`, `cnsa2`; `serial:` support for staged
   rollout; pre-task confirming `pqc_inventory` facts or gathering its own.
3. `scripts/verify-tls.sh` — POSIX-ish Bash script runnable outside Ansible:
   takes `host:port` (and optional expected group), runs
   `openssl s_client -groups ... -tls1_3`, prints negotiated group, supports
   `--all-groups` sweep across the configured list, exits non-zero when the
   expected hybrid group is not negotiated; degrades gracefully when the
   local openssl is <3.5 (warn, don't hard-fail on enumeration).

## Requirements

Numbered, testable — the builder must satisfy each:

1. **Detection first.** Before any change, gather per-daemon linked-OpenSSL
   facts: `openssl version` (CLI baseline), `nginx -V` + `ldd` on loaded
   modules/`mod_ssl.so` for Apache, `haproxy -vv`, lighttpd `ldd`. Record a
   `pqc_tls_capable` fact per daemon. Never infer capability from the CLI
   `openssl version` alone.
2. **Capability matrix.** `native` when linked OpenSSL ≥3.5;
   `crypto-policies` on RHEL ≥9.7 / SLES 15 SP7+ / SLE 16 (use
   `update-crypto-policies`/custom policy module, not raw openssl.cnf);
   `oqsprovider` opt-in on OpenSSL 3.0–3.4 with per-OS provider module path
   (e.g. Debian `/usr/lib/x86_64-linux-gnu/ossl-modules/`,
   RHEL `/usr/lib64/ossl-modules/`, FreeBSD `/usr/local/lib/ossl-modules/`)
   and `provider_sect`/`activate` + `system_default_sect` Groups wiring in
   openssl.cnf. oqsprovider is the experimental track (shared-context rule 7):
   require BOTH `pqc_tls_oqsprovider: true` AND `pqc_experimental: true`, and
   keep the `default` provider activated alongside it (oqsprovider depends on
   it for hashing/RNG). `skip-with-warning` otherwise (fail only under
   `pqc_strict: true`).
3. **Default group preference.** `pqc_tls_groups` default:
   `X25519MLKEM768:X25519:prime256v1:secp384r1`. `X25519` must always remain
   in the list for middlebox/ClientHello-fragmentation tolerance — assert
   this in the role (except when `pqc_tls_profile == 'pure'`, which by
   definition drops all classical groups).
4. **Profile variable.** `pqc_tls_profile` (default = the global
   `pqc_profile` value, i.e. `hybrid` unless overridden): `hybrid` = the
   above;
   `cnsa2` = `SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768:X25519` (prefer
   CNSA-aligned hybrid + pure ML-KEM-1024 where clients allow, retaining
   hybrid fallback); `pure` = `MLKEM1024:MLKEM768` only — explicitly
   non-default, warn loudly that it breaks all classical clients, require
   `pqc_tls_profile == 'pure'` to also set the canonical
   `pqc_pure_ack: true` (shared-context rule 11). Map profiles
   to tags (`pure_pqc`, `cnsa2`) per AGENTS.md.
5. **nginx.** Only write `ssl_conf_command Groups <list>;` (nginx ≥1.19.4)
   when a non-default ordering is needed or the profile demands it; document
   that default `auto` already negotiates hybrids on OpenSSL 3.5+. NEVER
   emit `ssl_ecdh_curve` with a classical-only pinned list; REMOVE or
   comment pre-existing pinned curve lists found (with backup + diff).
   Validate `nginx -t` before any reload; rollback handler restores backup
   and re-validates.
6. **Apache.** `SSLOpenSSLConfCmd Groups <list>` (≥2.4.8, mod_ssl ≥2.4.x
   against OpenSSL 3.5). Gate restart on BOTH `apachectl configtest` AND
   the linked-libssl check (a passing configtest does not prove the daemon
   will start — digest §7.1). Same pinned-list removal rule.
7. **HAProxy.** Set `ssl-default-bind-curves` and `ssl-default-server-curves`
   in `global` (colon-delimited list, same `:` separator as OpenSSL group
   lists — e.g. `X25519MLKEM768:X25519:prime256v1`); validate `haproxy -c -f`
   before reload; verify linked OpenSSL via `haproxy -vv`.
8. **lighttpd.** ≥1.4.83: assert default already includes X25519MLKEM768,
   remove stale classical pins. Older: emit
   `ssl.openssl.ssl-conf-cmd = ("Groups" => "<list>")`. Warn/skip when the
   build links GnuTLS or mbedTLS (no PQ path).
9. **System-wide.** Where no crypto-policies mechanism applies
   (Debian/Ubuntu/BSD, non-managed installs), write `system_default_sect`
   with `Groups = <list>` into openssl.cnf or a distro drop-in so
   non-web apps (PostgreSQL, Dovecot, curl-linked tools) inherit hybrids.
   On RHEL/SLES use crypto-policies instead; never hand-edit a
   crypto-policies-managed openssl.cnf.
10. **Postfix footgun.** If Postfix is managed/detected: ensure
    `tls_eecdh_auto_curves` is NOT pinning classical curves — clear it or
    scope changes via `tls_config_name`/`tls_eecdh_strong_curves` per
    Postfix docs; document why (digest §7.1).
11. **TLS version floor.** Enforce TLS 1.3-capable configuration for the
    hybrid groups; allow TLS 1.2 only when `pqc_tls_allow_tls12: true`
    (documented exception, default `false`), and log/warn that the host is
    running an NSA-recorded exception. Remove/avoid weak curves (sub-256-bit
    curves such as secp192r1/secp224r1 and binary-field `sect*` curves where
    removable safely) and deprecated finite-field DH groups (ffdhe* below
    3072) without breaking the daemon's documented minimum. Do NOT remove
    `prime256v1`/`secp384r1` — they are the required classical fallbacks in
    `pqc_tls_groups`.
12. **Safety.** Every file modification uses `backup: true` or an explicit
    archive task recording rollback steps; handlers restart/reload only
    after the daemon's own validator passes; all tasks are `--check`-safe
    (no-op + correct `changed` reporting) and `--diff`-friendly.
13. **Verification tasks.** Post-change, assert negotiated group via
    `openssl s_client -groups <each-group> -tls1_3 -connect 127.0.0.1:<port>`
    per enabled daemon where a local port exists; fail-forward (warn) rather
    than hard-fail unless `pqc_strict`, and register results for the
    `verify` tag.
14. **Idempotency.** No `shell`/`command` where a module exists; detection
    commands are `changed_when: false`; templates render identically on
    re-run; group-list changes are the only diff-producing path.
15. **Toggles, dry-run, and result registration.** The role is a no-op when
    `pqc_enabled: false` or `pqc_tls_enabled: false` (canonical gates per
    shared-context rule 11); honors `pqc_dry_run` (detect/report only —
    diffs and findings are produced, zero changes applied); and registers
    `pqc_verify_results.tls` (profile applied, per-daemon negotiated groups
    observed, pins removed) plus the domain-scoped facts
    `pqc_tls_findings`/`pqc_tls_capable` per shared-context rule 12.

## Acceptance criteria

- `ansible-lint` and `yamllint` clean on the role and playbook; role has
  `meta/main.yml`, molecule scenario, README with Rollback section.
- On a Debian 13 / Ubuntu 25.10+ / FreeBSD 15 molecule instance: running
  `playbooks/tls.yml` twice is idempotent; `scripts/verify-tls.sh
  localhost:443` reports `X25519MLKEM768` negotiated for a test nginx vhost.
- On an OpenSSL 3.0 target (Ubuntu 24.04/Debian 12/FreeBSD 14) the role
  skips-with-warning by default and offers the documented oqsprovider path;
  nothing restarts a daemon into a broken config.
- A pre-seeded `ssl_ecdh_curve prime256v1;` (or equivalent Apache/HAProxy
  pin) is removed/replaced and reported in `--diff`.
- `pqc_tls_profile: pure` + `pqc_pure_ack: true` yields ML-KEM-only groups;
  without `pqc_pure_ack` the role refuses with a clear message.
- `--check` run produces zero unintended `changed` results on a converged
  host.

## Out of scope

- Certificate/PKI work (ML-DSA certs, composite certs, CA issuance) — the
  PKI prompt owns that; this role only touches key-exchange groups and TLS
  version policy.
- Upgrading OpenSSL itself or building oqsprovider/liboqs from source (the
  role may document/recommend and gate on it, and may install the FreeBSD
  port, but distribution upgrade orchestration belongs to the system prompt).
- Client-side TLS (browsers, curl) beyond the system-wide Groups default.
- IPsec/VPN key exchange — separate prompt.
- Tomcat/Java, Go, Python runtime-specific TLS config beyond a documented
  note (e.g., Python `set_ecdh_curve()` pinning is a known footgun — flag
  it in README, don't try to rewrite application code).
