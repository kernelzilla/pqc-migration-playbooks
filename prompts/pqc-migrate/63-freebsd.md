---
name: 63-freebsd
order: 63
depends_on: [00-shared-context, 10-inventory]
delivers: [roles/platform_freebsd/, docs/platform-freebsd.md, docs/testing-freebsd.md]
---
# FreeBSD platform layer (14.x / 15.x)

## Objective

Generate the FreeBSD platform role and operator documentation for the
`fluxcapacitor.pqc` collection. The role must bring FreeBSD 14.x and 15.x
hosts to PQC-by-default wherever the base system supports it, expose honest
opt-in paths where it does not, and do all of it non-disruptively per
`AGENTS.md` (hybrid-first, idempotent, detect-before-configure, staged sshd
changes, verify-don't-assume, backup + rollback for every config touch).

`00-shared-context.md` is prepended to this prompt: reuse the shared `pqc_*`
variable contract, tags (`inventory`, `tls`, `ssh`, `vpn`, `verify`,
`contain`, `pure_pqc`), collection layout under
`collections/ansible_collections/fluxcapacitor/pqc/`, and the per-surface
classification vocabulary (`pq-ready` / `hybrid` / `classical-only` /
`contained` / `unmeasured`) emitted for the `verify` role.

## Context and facts

Treat `docs/pqc-research-digest.md` (§5 component baselines, §6 distro matrix
FreeBSD rows and packaging notes, §7 operational gotchas, §8 verification
commands) as the authoritative baseline. The load-bearing facts for this
role:

- **FreeBSD 15.x (15.0 Dec 2025, 15.1 Jun 2026)**: OpenSSL **3.5.x in base**
  (ML-KEM/ML-DSA/SLH-DSA in the default provider; default TLS 1.3 group list
  already prefers `X25519MLKEM768`) and **OpenSSH 10.0p2 in base**
  (`mlkem768x25519-sha256` is the default KEX). Official `pkg` packages link
  base OpenSSL, so pkg-installed nginx/apache/lighttpd/haproxy inherit PQC
  TLS groups for free once the base system is 15.x. Job here is **verify +
  enforce defaults + remove stale pins**, not enablement.
- **FreeBSD 14.4 (Mar 2026) and later 14.x**: OpenSSH **10.0p2 in base** →
  mlkem KEX default already. OpenSSL **3.0.x in base (3.0.20 at 14.4)** —
  upstream EOL **September 7, 2026**; the role must surface a
  migrate-to-15 recommendation flag in its report output. TLS PQC path:
  `security/openssl-oqsprovider` port/pkg (oqsprovider **0.12.0**, pulls
  **liboqs 0.16.0**), activated via `provider_sect` in
  `/etc/ssl/openssl.cnf`; module lands at
  `/usr/local/lib/ossl-modules/oqsprovider.so`.
- **FreeBSD 14.3**: OpenSSH **9.9p2** — `mlkem768x25519-sha256` is supported
  but `sntrup761x25519-sha512` is still preferred; the role must **pin
  mlkem first** in `KexAlgorithms` (keeping sntrup761 + curve25519 as
  fallbacks). OpenSSL 3.0.16.
- **FreeBSD ≤14.2**: OpenSSH ≤9.8 → `sntrup761x25519-sha512` is the best
  available KEX (a PQ-but-not-NIST-standardized algorithm). Pin it first and
  classify SSH as `hybrid`/legacy-floor, TLS as `classical-only` unless the
  oqsprovider path applies.
- **Ports tree knobs**: `DEFAULT_VERSIONS += ssl=openssl35` (or
  `openssl36`) in `/etc/make.conf` forces ports to link the OpenSSL 3.5/3.6
  port instead of base — **requires a full poudriere/pkg rebuild of all
  OpenSSL-linked ports**. This is a heavy hammer: opt-in variable only,
  never the default, and the role must emit an explicit warning.
- **Pkgbase (15.x)**: base may be managed as `FreeBSD-*` packages
  (`FreeBSD-openssl-lib`, `FreeBSD-openssl`, `FreeBSD-openssh`, …). Detect
  pkgbase systems (`pkg which /usr/bin/openssl`), and when pinning base
  component versions use `pkg lock`/`pkg unlock` rather than assuming
  `freebsd-update` semantics.
- **Base updates**: `freebsd-update fetch/install` for non-pkgbase systems;
  `pkg upgrade` for packages. Role does not run upgrades by default — it
  checks whether the installed versions meet the floors and reports.
- **VPN**: `security/strongswan` **6.1.0** in ports (ML-KEM via RFC 9370
  `ke1_mlkem768` / `x25519-ke1_mlkem768` proposals; ≥6.0.2 can use the
  OpenSSL 3.5 backend). `net/rosenpass` **0.2.3** is packaged — PQ handshake
  feeding WireGuard `PresharedKey`; needs the `if_wg` kernel module
  (`kldload if_wg`, `if_wg_load="YES"` in `/boot/loader.conf`) plus two UDP
  ports (rp + wg). There is **no IKE daemon in base** — strongSwan is the
  only supported IKEv2 path.
- **Operational gotchas (digest §7)** that this role must actively handle:
  pinned `KexAlgorithms`/`Ciphers`/`MACs` hardening lines in
  `/etc/ssh/sshd_config` (and `/usr/local/etc/ssh/` for
  openssh-portable) silently kill mlkem — note that the **stock
  FreeBSD `sshd_config` ships no `Include` directive**, so files under
  `/etc/ssh/sshd_config.d/*` are inert unless an operator added one;
  still audit that dir (stale drop-ins both confuse operators and can
  silently activate if an `Include` appears later); `ssl_ecdh_curve X25519:...`
  lines in nginx/apache/postfix configs pin classical-only groups — audit
  and (opt-in) remove them; keep `X25519` in every group list as a fallback
  because the 1,216-byte X25519MLKEM768 ClientHello share fragments and
  breaks on bad middleboxes.
- **Out-of-scope fact to document**: GELI/ZFS at-rest encryption is
  symmetric-only (AES-256 ≈ 128-bit post-Grover) — no migration needed;
  say so in the doc and move on.

## Deliverables

1. `roles/platform_freebsd/` — complete role:
   `tasks/main.yml` plus `facts.yml`, `openssl.yml`, `openssh.yml`,
   `tls_services.yml`, `vpn.yml`, `pkgbase.yml`, `containment.yml`,
   `rollback.yml`; `handlers/main.yml`; `defaults/main.yml`;
   `vars/FreeBSD-14.yml` and `vars/FreeBSD-15.yml` (version floors);
   `templates/openssl-cnf-providers.cnf.j2`,
   `templates/sshd_kex_dropin.conf.j2`, `templates/swanctl.conf.j2`,
   `templates/rosenpass.rc.j2`; `meta/main.yml`;
   `molecule/default/` skeleton (see testing notes); `README.md` with a
   `Rollback` section.
2. `docs/platform-freebsd.md` — operator guide: per-release support matrix,
   what the role does on each release, pre-flight audit output, rollback,
   and copy-pasteable manual verification commands.
3. `docs/testing-freebsd.md` — molecule/Vagrant test notes (Docker cannot
   run FreeBSD — say so plainly and give the real test strategy).

Note: this prompt does **not** ship `playbooks/platform.yml` — FreeBSD
dispatch happens via `playbooks/site.yml` (prompt 90). The shared
`platform.yml` owned by prompts 60–62 may optionally add a matching BSD
dispatch block, but `site.yml` remains the authoritative entry point.

## Requirements

1. **Facts first.** `facts.yml` must gather and register:
   `ansible_distribution == "FreeBSD"`,
   `ansible_distribution_version` (and `freebsd-version -ku` when
   available), base OpenSSL version+path (`openssl version -a`, detect base
   vs `/usr/local/bin/openssl`), sshd version (`sshd` does not self-report;
   use `ssh -V` and `pkg query`/`freebsd-version` heuristics), whether the
   system is pkgbase (`pkg which /sbin/init` or `/usr/bin/openssl`), and
   installed relevant pkgs (`pkg query '%n-%v'` for
   `openssl-oqsprovider`, `liboqs`, `strongswan`, `rosenpass`,
   `wireguard-kmod`, `nginx`, `apache24`, `haproxy`, `lighttpd`,
   `openssh-portable`). All as `pqc_freebsd_facts.*` — no configuration
   happens before this task file completes.
2. **Release gating.** Branch on a normalized `pqc_freebsd_track` fact:
   `15` (≥15.0), `14.4+`, `14.3`, `≤14.2`, or `unsupported` (<14.0 → skip
   with warning unless `pqc_strict: true`, then fail).
3. **FreeBSD 15.x path — verify/enforce, not enable.**
   a. Assert base OpenSSL ≥3.5 and `openssl list -tls-groups -tls1_3`
      output contains `X25519MLKEM768`; `openssl list -kem-algorithms`
      contains `ML-KEM-768`/`ML-KEM-1024`.
   b. Assert base OpenSSH ≥10.0 and `sshd -T -C user=root,host=x,addr=1.2.3.4
      | grep -i kexalgorithms` lists `mlkem768x25519-sha256` first.
   c. Audit — and when `pqc_freebsd_remove_stale_pins: true` (default true
      for 15.x), remove or comment — any explicit `KexAlgorithms` lines in
      `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf`, and
      `/usr/local/etc/ssh/sshd_config*` that do NOT put mlkem first, because
      stale hardening pins silently keep classical KEX. Always `backup: true`.
   d. Same audit for TLS: `ssl_ecdh_curve`, `ssl_conf_command ... Groups`,
      Apache `SSLOpenSSLConfCmd Groups`, Postfix `tls_eecdh_auto_curves`.
      Removing a pin is the fix on 15.x — the OpenSSL 3.5 default list is
      already correct. Never *add* a group list on 15.x unless
      `pqc_profile: pure` **and** `pqc_pure_ack: true` (canonical ack gate,
      shared-context rule 11; then pin `MLKEM768`/`MLKEM1024` pure groups,
      tagged `pure_pqc`).
4. **FreeBSD 14.4+/14.3/≤14.2 SSH path.**
   a. 14.4+: same verify-as-15 for sshd (10.0p2 default mlkem); still run
      the stale-pin audit.
   b. 14.3: template a managed `KexAlgorithms` line pinning
      `mlkem768x25519-sha256` FIRST, then `sntrup761x25519-sha512`,
      then `curve25519-sha256`. Placement: **default in-file**
      `lineinfile` block — every OpenSSH ≥8.2 sshd *parses* `Include`,
      but the stock FreeBSD `sshd_config` does not `Include` any
      drop-in dir, so an unmanaged `/etc/ssh/sshd_config.d/*.conf`
      would be silently inert. Only drop a file into a dir the active
      config already `Include`s — or, under
      `pqc_freebsd_sshd_include_dropin: true`, have the role add
      `Include /etc/ssh/sshd_config.d/*.conf` at the TOP of
      `sshd_config` first (for most keywords the first obtained value
      wins, so top placement makes the drop-in take precedence).
      Validate with `sshd -t` before any restart.
   c. ≤14.2: pin `sntrup761x25519-sha512` first and set
      `pqc_platform_facts.ssh.classification: hybrid` with note
      "sntrup761 floor — NIST-standardized mlkem requires OS upgrade".
   d. Every sshd config change must follow AGENTS rule 1: `sshd -t`
      validation, handler-notified restart (never mid-play `service sshd
      restart` inline), documented staged-second-sshd procedure in the
      role README, and a rollback handler restoring the backed-up config.
5. **FreeBSD 14.x TLS path — oqsprovider.** When
   `pqc_freebsd_oqsprovider: true` (default true on 14.4+). On ≤14.2
   base OpenSSL (<3.0.14), keep the enabled oqsprovider group list
   bounded — those builds had a hard ~44-group limit that could crash
   TLS clients when oqsprovider registers its full set:
   a. `pkg install -y openssl-oqsprovider` (assert it pulls `liboqs`);
      verify `/usr/local/lib/ossl-modules/oqsprovider.so` exists.
   b. Activate via a `blockinfile`-managed `provider_sect` stanza in
      `/etc/ssl/openssl.cnf` (activate `oqsprovider` + keep `default`
      provider active — `[provider_sect]` with `default = default_sect`
      and `oqsprovider = oqsprovider_sect`, `activate = 1` in each
      sect; **`[oqsprovider_sect]` must also carry
      `module = /usr/local/lib/ossl-modules/oqsprovider.so`** — the .so
      lives under the ports prefix, outside base OpenSSL's default
      module search dir; the pkg ships an `oqsprovider.cnf` stanza with
      exactly this `module =` directive which may be merged instead),
      template provided, `backup: true`, idempotent marker block.
   c. Post-check: `openssl list -providers` shows `oqsprovider`, and
      `openssl list -kem-algorithms -provider oqsprovider` lists its
      hybrid groups (`x25519_mlkem768`, `p256_mlkem768`, …
      `@ oqsprovider`) — `-kem-algorithms` works on all OpenSSL 3.x,
      while `openssl list -tls-groups` exists only on ≥3.5 and is NOT
      usable on 14.x base 3.0.x.
   d. Register flag `pqc_freebsd_openssl30_eol: true` and emit a warning +
      report field recommending migration to FreeBSD 15 (base OpenSSL 3.0
      is upstream-EOL Sep 7, 2026).
   e. On 14.x, TLS group lists for nginx/apache must then be set
      explicitly to an oqsprovider hybrid group (e.g.
      `X25519MLKEM768`-equivalent such as `x25519_mlkem768`/
      `p256_mlkem768` per oqsprovider naming — enumerate at runtime via
      `openssl list -kem-algorithms -provider oqsprovider` or validate a
      candidate with `openssl s_client -groups <name>`, which fails at
      SSL_CTX setup on an unknown group; do not hardcode blindly); keep
      `X25519`/`prime256v1` fallback last.
6. **TLS service config tasks** (`tls_services.yml`): detect which of
   nginx/apache24/haproxy/lighttpd/postfix are installed; audit configs for
   curve pins (grep-based read-only audit always runs; mutation is opt-in
   via `pqc_freebsd_fix_tls_pins: true`); apply per-service group config
   only through each daemon's supported directive; gate ALL service
   restarts behind `pqc_freebsd_restart_services` (list whitelist, default
   `[]` = audit-and-report only, changes staged but `restart` handlers
   skipped with an explicit note).
7. **VPN tasks** (`vpn.yml`, tag `vpn`, all opt-in):
   a. When `pqc_freebsd_strongswan: true`: `pkg install strongswan`,
      assert version ≥6.0.0 (6.1.0 expected), template `swanctl.conf`
      child SA proposals with `ke1_mlkem768` (and `x25519-ke1_mlkem768`
      hybrid default; pure `ke1_mlkem1024` under `pure_pqc`), enable in
      `rc.conf` via `sysrc strongswan_enable=YES`.
   b. When `pqc_freebsd_rosenpass: true`: `pkg install rosenpass`
      (0.2.3+), `sysrc if_wg_load=YES` equivalent loader config
      (`/boot/loader.conf` `if_wg_load="YES"` + `kldload if_wg` now),
      template the rosenpass+wireguard service wiring, document the
      two-UDP-port requirement (rp + wg).
   c. Neither VPN path is default; both skip cleanly with a report note
      when the pkg is unavailable on the release.
8. **Package/base management:**
   a. Never run `freebsd-update install` or `pkg upgrade` implicitly.
      Provide `pqc_freebsd_run_pkg_upgrade: false` opt-in; when false,
      report missing/outdated floors only.
   b. Detect pkgbase (15.x): if `pkg which /usr/bin/openssl` resolves to a
      `FreeBSD-openssl*` package, record it, and use `pkg lock`/`pkg
      unlock` tasks (opt-in `pqc_freebsd_pkgbase_lock: false`) instead of
      freebsd-update guidance; the doc must explain both update models.
   c. `DEFAULT_VERSIONS ssl=openssl35/36` `/etc/make.conf` snippet:
      rendered ONLY when `pqc_freebsd_ports_ssl35: true` (default false),
      and the task must `debug`-emit the poudriere full-rebuild warning
      ("every OpenSSL-linked port must be rebuilt — this is an opt-in
      build strategy, not a default").
9. **Containment** (`containment.yml`, tag `contain`): surfaces that
   cannot reach PQC on this release (e.g., TLS on ≤14.3 without
   oqsprovider, anything on ≤14.2, Kerberos/PKINIT adjacencies) get a
   registered `pqc_surfaces[]` entry with `classification: contained` or
   `classical-only`, a one-line reason, and a recommended action — consumed
   by the `verify` role and `pqc-report.sh`.
10. **Idempotency & safety:** no `shell`/`command` where a module exists
    (`pkgng`, `sysrc`, `blockinfile`, `lineinfile`, `template`,
    `freebsd_update` where applicable); `creates:`/`changed_when` guards on
    unavoidable commands; `--check` and `--diff` safe (audit tasks read-only,
    version probes `changed_when: false`); every file mutation backs up.
    The role is a no-op when `pqc_enabled: false` or
    `pqc_policy_enabled: false` and honors `pqc_dry_run` (detect/report
    only, zero mutations) per shared-context rule 11.
11. **Verify-role contract:** populate `pqc_platform_facts` (dict per
    surface: `tls`, `ssh`, `ipsec`, `wireguard`) with `classification`,
    `negotiated_check_cmd`, `floor_met` booleans so `roles/verify` (prompt
    70) and `scripts/pqc-report.sh` can consume them uniformly; register
    `pqc_status` (platform readiness enum, shared-context rule 12), merge
    findings into `pqc_verify_results.policy`, and expose
    `pqc_policy_findings` (normalized finding dicts) per the same rule.
12. **Molecule/Vagrant notes** (`docs/testing-freebsd.md` + role
    `molecule/`): state explicitly that molecule's docker driver cannot
    test FreeBSD; ship a `molecule/default/` scenario using the
    `delegated` driver plus a documented `Vagrantfile` matrix
    (`freebsd/FreeBSD-14.3-RELEASE`, `freebsd/FreeBSD-15.0-RELEASE` or
    `generic/freebsd14`/`generic/freebsd15` boxes on VirtualBox/bhyve), a
    testinfra assertion list mirroring requirements 3–5 (sshd -T parse,
    openssl list groups, provider list, config greps), and a manual
    smoke-test checklist (spin VM → run role → run verify playbook →
    `openssl s_client`/`ssh -v` probes from the host).
13. **Docs** (`docs/platform-freebsd.md`): release matrix table (15.x /
    14.4+ / 14.3 / ≤14.2 × TLS, SSH, IPsec, WG+rosenpass — what is
    default-on vs opt-in vs contained), OpenSSL 3.0 EOL warning box, pkgbase
    section, poudriere/DEFAULT_VERSIONS warning box, manual verification
    command list (`openssl s_client -groups <hybrid-group> -tls1_3
    -connect` — the group name must exist in the *client's* OpenSSL:
    `X25519MLKEM768` native on ≥3.5, `x25519_mlkem768` via oqsprovider
    on 14.x; `-curves` is the ≤3.0-era synonym flag,
    `openssl list -tls-groups -tls1_3` (≥3.5 only — use
    `openssl list -kem-algorithms` on 3.0), `sshd -T -C
    user=root,host=x,addr=1.2.3.4 | grep -i kex` (`-C` connection spec
    is required when run as root), `ssh -v host 2>&1 | grep 'kex:
    algorithm'`, `swanctl --list-sas`, `wg show` preshared-key check),
    and per-change rollback steps.
14. **AGENTS.md compliance:** hybrid-by-default; `pqc_experimental` gate for
    any non-NIST/non-IETF-standard oqsprovider algorithms; all
    `pqc_freebsd_*` vars documented in `defaults/main.yml` with comments;
    tags applied (`tls`, `ssh`, `vpn`, `inventory`, `verify`, `contain`,
    `pure_pqc`); README `Rollback` section.

## Acceptance criteria

- `ansible-lint` and `yamllint` clean; role parses under
  `ansible-playbook --syntax-check`.
- `--check --diff` run on a FreeBSD 15.x host produces zero changes on a
  already-correct system (idempotent verify path).
- On a simulated/VM 15.x host with a stale `KexAlgorithms` pin in
  `sshd_config`, the role removes it and `sshd -T` afterwards lists
  `mlkem768x25519-sha256` first.
- On a 14.4 VM with `pqc_freebsd_oqsprovider: true`, post-run
  `openssl list -providers` shows `oqsprovider` and the EOL warning flag is
  registered in `pqc_surfaces`/facts output.
- No task restarts `sshd`, nginx, apache, or strongswan unless the
  corresponding var/whitelist permits it; every restart goes through a
  handler preceded by config validation (`sshd -t`, `nginx -t`,
  `apachectl configtest`).
- `docs/platform-freebsd.md` release matrix matches the digest §6 rows
  exactly (versions, defaults, EOL date).
- `docs/testing-freebsd.md` names concrete Vagrant boxes and maps each
  testinfra assertion to a requirement number above.

## Out of scope

- Orchestrating the FreeBSD 14→15 OS upgrade itself (recommend + flag only).
- Building ports from source / running poudriere builds (the make.conf
  knob is opt-in staging only).
- GELI/ZFS/disk encryption — symmetric, no PQ migration needed (doc note
  only).
- DNSSEC validation, Kerberos/PKINIT internals, Wi-Fi — beyond TLS/SSH/VPN
  containment flags.
- PF/ipfw firewall reconfiguration beyond documenting the rosenpass
  two-UDP-port requirement.
- TLS certificate issuance / PKI (owned by the PKI prompt).
- Any non-FreeBSD platform.
