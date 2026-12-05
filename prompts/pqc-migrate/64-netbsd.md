---
name: 64-netbsd
order: 64
depends_on: [00-shared-context, 10-inventory]
delivers: [roles/platform_netbsd/, docs/platform-netbsd.md]
---
# NetBSD platform layer (10.x / 11.x)

## Objective

Generate the NetBSD platform role and operator documentation for the
`fluxcapacitor.pqc` collection. The role must bring NetBSD 10.x and 11.x
hosts to PQC-by-default where the base system supports it, wire in the
pkgsrc paths where base is too old, never configure NetBSD's abandoned IKEv1
daemon, and do everything non-disruptively per `AGENTS.md` (hybrid-first,
idempotent, detect-before-configure, staged sshd changes,
verify-don't-assume, backup + rollback for every config touch).

`00-shared-context.md` is prepended to this prompt: reuse the shared `pqc_*`
variable contract, tags (`inventory`, `tls`, `ssh`, `vpn`, `verify`,
`contain`, `pure_pqc`), collection layout under
`collections/ansible_collections/fluxcapacitor/pqc/`, and the per-surface
classification vocabulary (`pq-ready` / `hybrid` / `classical-only` /
`contained` / `unmeasured`) emitted for the `verify` role.

## Context and facts

Treat `docs/pqc-research-digest.md` (§5 component baselines, §6 distro
matrix NetBSD rows and packaging notes, §7 operational gotchas, §8
verification commands) as the authoritative baseline. The load-bearing
facts for this role:

- **NetBSD 11.x (11.0 Aug 2026, 11.1 Nov 2026)**: **OpenSSL 3.5.7+ in
  base** (ML-KEM/ML-DSA/SLH-DSA in the default provider) and **OpenSSH
  10.3/10.6 in base** — `mlkem768x25519-sha256` default KEX, and on 10.6
  `ssh-mldsa44-ed25519` composite host-key signatures enabled by default
  (additive — classical signature fallback is `ecdsa-sha2-nistp384`;
  standalone Ed25519 deprecated). TLS+SSH PQC is **default-on**;
  the job is verify/enforce + optional explicit `Groups` pinning in
  `/etc/openssl/openssl.cnf` (NetBSD's base openssl.cnf lives under
  `/etc/openssl/`, not `/etc/ssl/`).
- **NetBSD 10.x (10.2 Sep 2026)**: **OpenSSL 3.0.21 in base** — too old for
  native PQC but new enough to load providers → TLS PQC via pkgsrc
  `oqs-provider` (**0.10.0**; ships an openssl.cnf stanza; module at
  `/usr/pkg/lib/ossl-modules/oqsprovider.so`), activated in
  `/etc/openssl/openssl.cnf` `provider_sect` (keep the `default` provider
  active alongside it). Base OpenSSH **9.6** → best KEX is
  `sntrup761x25519-sha512` (default; PQ but not NIST-standardized). For
  mlkem SSH, pkgsrc `security/openssh` **10.5p1** installs alongside base
  under `/usr/pkg/` — the operator chooses: keep base sshd (sntrup761-only
  → classify `hybrid` floor) or run the pkgsrc sshd (mlkem → `pq-ready`),
  controlled by `pqc_netbsd_pkgsrc_sshd`.
- **pkgsrc linkage reality**: linkage is **mixed, not uniform** —
  binaries built against base ("builtin") OpenSSL read
  `/etc/openssl/openssl.cnf`; binaries linked to pkgsrc's own
  `security/openssl` (`/usr/pkg/lib/libssl*`) read pkgsrc's cnf
  (`/usr/pkg/etc/openssl/openssl.cnf` — resolve via `pkg_info`/the
  package's PKG_SYSCONFDIR). pkgsrc selects builtin-vs-pkgsrc via
  `PREFER_PKGSRC`/`PREFER_NATIVE` + whatever the binary build linked —
  **detect per daemon with `ldd <bin> | grep libssl`**, never assume;
  the oqsprovider stanza must land in EVERY openssl.cnf a TLS-exposed
  daemon actually reads. `PREFER_PKGSRC=openssl` + full pkgsrc rebuild
  is the heavier opt-in path (`pqc_netbsd_prefer_pkgsrc_ssl`, default
  false) — document it, stage the `mk.conf` line only when enabled,
  warn about the rebuild blast radius.
- **IPsec — the hard part**: base ships `racoon`, an **abandoned IKEv1**
  daemon (upstream dead since 2014, known issues). The role must **never
  configure racoon** — if it is found enabled/present, emit a `contained`
  classification + recommendation to disable and replace. pkgsrc-wip
  strongSwan is only **5.7.1** — too old for RFC 9370 ML-KEM (needs
  ≥6.0.0, preferably ≥6.0.2 for the OpenSSL 3.5 backend). Options, in
  order: (a) opt-in source build of strongSwan ≥6.0.2 via
  `pqc_netbsd_strongswan_source` (fetch/verify/build/install tasks, all
  idempotent with `creates:` guards); (b) default = document the gap and
  classify IPsec `contained`. **rosenpass is unpackaged** on NetBSD →
  opt-in source build or document the out-of-band PresharedKey procedure
  for WireGuard.
- **System management reality**: NetBSD uses `rc.conf` + `service(8)` +
  `rc.d` scripts (no systemd; Ansible's `service` module works, but
  enablement is `rc.conf` lines — manage via `sysrc` where present or
  `lineinfile` on `/etc/rc.conf`); binary packages via `pkgin`
  (`pkg_add`/`pkgin install`); pkgsrc source tree at `/usr/pkgsrc`; there
  is **no distro crypto-policies framework** — policy is expressed through
  `/etc/openssl/openssl.cnf`, `sshd_config`, and per-daemon config, so this
  role is the policy layer. Base updates via `sysupgrade`/`sysinst` are
  out of scope — report version floors only.
- **Operational gotchas (digest §7)** that apply here too: stale
  `KexAlgorithms`/`ssl_ecdh_curve`-style pins silently kill PQC — audit
  them; keep `X25519` in group lists (1,216-byte ClientHello share
  fragmentation / bad-middlebox tolerance); adding PQ group names on an
  OpenSSL <3.5/non-provider setup passes configtest but fails at service
  start — validate the *linked* library and provider list, not just
  `openssl version`.
- **Out-of-scope fact to document**: NetBSD cgd(4)/ZFS at-rest encryption
  is symmetric-only — no PQ migration needed; say so and move on.

## Deliverables

1. `roles/platform_netbsd/` — complete role:
   `tasks/main.yml` plus `facts.yml`, `openssl.yml`, `openssh.yml`,
   `tls_services.yml`, `vpn.yml`, `containment.yml`, `rollback.yml`;
   `handlers/main.yml`; `defaults/main.yml`; `vars/NetBSD-10.yml` and
   `vars/NetBSD-11.yml`; `templates/openssl-cnf-providers.cnf.j2`,
   `templates/sshd_kex_dropin.conf.j2`, `templates/rc.conf.d.j2` (or
   rc.d script template for pkgsrc sshd/strongswan),
   `templates/strongswan-swanctl.conf.j2`; `meta/main.yml`;
   `molecule/default/` skeleton with delegated-driver + Vagrant notes;
   `README.md` with a `Rollback` section.
2. `docs/platform-netbsd.md` — operator guide: per-release support matrix,
   base-vs-pkgsrc decision points (esp. the sshd choice and racoon
   replacement), what the role does per release, rollback, manual
   verification commands, and a Testing section documenting the
   Vagrant/manual-VM matrix (Docker cannot run NetBSD — same constraint
   as FreeBSD, state it plainly).

Note: this prompt does **not** ship `playbooks/platform.yml` — NetBSD
dispatch happens via `playbooks/site.yml` (prompt 90). The shared
`platform.yml` owned by prompts 60–62 may optionally add a matching BSD
dispatch block, but `site.yml` remains the authoritative entry point.

## Requirements

1. **Facts first.** `facts.yml` registers `pqc_netbsd_facts.*`:
   `ansible_distribution == "NetBSD"`,
   `ansible_distribution_version` (cross-check `uname -r` / `sysctl
   kern.osrelease`), base OpenSSL version (`/usr/bin/openssl version -a`
   — distinguish base vs `/usr/pkg/bin/openssl`), base sshd version
   (`ssh -V`; base sshd under `/usr/sbin/sshd` vs pkgsrc
   `/usr/pkg/sbin/sshd`), pkgin presence and installed relevant packages
   (`pkgin list` / `pkg_info` for `oqs-provider`, `openssh`, `nginx`,
   `apache`, `strongswan`, `liboqs`), whether `/usr/pkgsrc` exists, and
   whether `racoon` is installed/enabled (`/etc/rc.conf` `racoon=YES`,
   `/usr/sbin/racoon` presence, `ipsec-tools` pkg). No configuration before
   facts complete.
2. **Release gating.** Normalize `pqc_netbsd_track`: `11` (≥11.0),
   `10` (10.x), or `unsupported` (<10 → skip-with-warning unless
   `pqc_strict`, then fail).
3. **NetBSD 11.x path — verify/enforce + optional pin.**
   a. Assert base OpenSSL ≥3.5 and `openssl list -tls-groups -tls1_3`
      contains `X25519MLKEM768`; `openssl list -kem-algorithms` contains
      ML-KEM entries.
   b. Assert base OpenSSH ≥10.0 and `sshd -T -C
      user=root,host=x,addr=1.2.3.4` (a `-C` connection spec is required
      when `sshd -T` runs as root) shows effective `kexalgorithms`
      starting with `mlkem768x25519-sha256`; run the stale-pin audit on
      `/etc/ssh/sshd_config` (stock NetBSD config has **no `Include`
      directive** — upstream refuses to add one, so files under
      `sshd_config.d/` are inert unless an operator hand-added an
      `Include`; audit the dir anyway, and for managed pins prefer an
      in-file block or a top-of-file `Include`, since the first
      obtained value wins) and `/usr/pkg/etc/ssh/sshd_config`, removing
      non-mlkem-first pins when `pqc_netbsd_remove_stale_pins: true`
      (default true on 11.x), `backup: true` always.
   c. Optionally (when `pqc_netbsd_pin_groups: true`) write an explicit
      `Groups = X25519MLKEM768:X25519:P-256` (hybrid default; pure
      `MLKEM768`/`MLKEM1024` under `pure_pqc`, which additionally requires
      `pqc_pure_ack: true` per shared-context rule 11) into the
      `ssl_sect`/`system_default_sect` of `/etc/openssl/openssl.cnf` —
      this is the NetBSD equivalent of a crypto-policy knob since no
      policy framework exists; make it clearly marked, templated, and
      backed up.
   d. On base OpenSSH 10.6 hosts, note (report field only, no action)
      that `ssh-mldsa44-ed25519` host-key sigs are default-on and that
      `ecdsa-sha2-nistp384` is the retained classical signature
      fallback — standalone Ed25519 keys are flagged for rotation.
4. **NetBSD 10.x SSH path — the operator's choice.**
   a. Default (`pqc_netbsd_pkgsrc_sshd: false`): keep base sshd; pin
      `KexAlgorithms sntrup761x25519-sha512,...` explicitly first (it is
      default already — pinning documents intent and guards against
      downgrade); classify SSH `hybrid` with note "sntrup761 floor —
      NIST mlkem needs pkgsrc sshd or NetBSD 11".
   b. Opt-in (`pqc_netbsd_pkgsrc_sshd: true`): `pkgin install openssh`
      (assert ≥10.0 — 10.5p1 in pkgsrc), provision host keys under
      `/usr/pkg/etc/ssh/` (pkgsrc sshd reads
      `/usr/pkg/etc/ssh/ssh_host_*` — generate with the pkgsrc
      `ssh-keygen -A` or seed from base keys; sshd will not start
      without them), render a separate
      `/usr/pkg/etc/ssh/sshd_config` from template with mlkem-first
      `KexAlgorithms`, wire an rc.d script so pkgsrc sshd can run on an
      alternate port OR replace base on :22 per
      `pqc_netbsd_pkgsrc_sshd_takeover` (default false = parallel
      instance on `pqc_netbsd_pkgsrc_sshd_port`, default 2222), set
      rc.conf vars via `lineinfile`/`sysrc`. Never kill base sshd until
      the pkgsrc instance validates (`/usr/pkg/sbin/sshd -t`) and a
      connectivity check passes — AGENTS rule 1 applies in full; the
      takeover path must document the exact rollback
      (re-enable `sshd=YES`, `service sshd restart`, remove pkgsrc rc.d).
   c. Document in the role README and the platform doc that this is a
      deliberate ops choice: base sshd stays sntrup761-only on 10.x.
5. **NetBSD 10.x TLS path — oqs-provider.**
   a. When `pqc_netbsd_oqsprovider: true` (default true on 10.x):
      `pkgin install oqs-provider` (0.10.0); verify
      `/usr/pkg/lib/ossl-modules/oqsprovider.so` exists; merge/activate
      the shipped stanza into `/etc/openssl/openssl.cnf` `provider_sect`
      via `blockinfile` (keep `default` provider activated) —
      **`[oqsprovider_sect]` must carry
      `module = /usr/pkg/lib/ossl-modules/oqsprovider.so`** because the
      .so sits under the pkgsrc prefix, outside base OpenSSL's default
      module search dir; `backup: true`, idempotent marker.
   b. Post-check `openssl list -providers` shows the oqs provider and
      `openssl list -kem-algorithms -provider oqsprovider` lists its
      hybrid groups (`x25519_mlkem768`, `p256_mlkem768`, …
      `@ oqsprovider`) — `-kem-algorithms` works on every OpenSSL 3.x,
      while `openssl list -tls-groups` exists only on ≥3.5 (unusable on
      10.x base 3.0.21); `openssl s_client -groups <candidate>` against
      a real listener corroborates negotiation. Classify TLS `hybrid`
      on success, `classical-only`+containment note on
      failure/unavailable pkg.
   c. The cnf change covers exactly the daemons whose linked libssl
      reads it — confirm per daemon with `ldd <bin> | grep libssl`
      (base `/lib/libssl*` vs pkgsrc `/usr/pkg/lib/libssl*`); daemons on
      pkgsrc OpenSSL need the same provider stanza staged into the
      pkgsrc cnf (`/usr/pkg/etc/openssl/openssl.cnf` — verify the
      package's PKG_SYSCONFDIR). Then audit daemon configs for curve
      pins (grep audit always; fixes via `pqc_netbsd_fix_tls_pins`,
      restarts gated by `pqc_netbsd_restart_services` whitelist,
      default `[]`).
   d. `PREFER_PKGSRC=openssl` rebuild path: when
      `pqc_netbsd_prefer_pkgsrc_ssl: true` (default false), stage a
      `/etc/mk.conf` `lineinfile` entry and emit the full-rebuild warning
      — staging only, never trigger a pkgsrc bulk rebuild from the role.
6. **IPsec/VPN tasks** (`vpn.yml`, tag `vpn`):
   a. **racoon containment (always runs):** if racoon is installed or
      enabled, emit `pqc_surfaces[]` entry `ipsec: contained` with reason
      "abandoned IKEv1 daemon, upstream dead since 2014" and recommended
      action "disable `racoon=YES`, replace with strongSwan ≥6.0.2".
      When `pqc_netbsd_disable_racoon: true` (default false), set
      `racoon=NO`/remove the rc.conf line and stop the service via
      handler. NEVER render a racoon.conf or otherwise configure it.
   b. **strongSwan (opt-in source build):** when
      `pqc_netbsd_strongswan_source: true` (default false): fetch
      strongSwan ≥6.0.2 tarball (version var
      `pqc_netbsd_strongswan_version`, default `6.1.0` target where
      available), checksum-verify, configure with the OpenSSL backend
      (`--enable-openssl` + ML plugin per digest §5), build+install under
      `/usr/pkg` or `/usr/local` with `creates:` guards on every
      non-idempotent step, install an rc.d script template, enable via
      rc.conf only when `pqc_netbsd_strongswan_enable: true`, template
      `swanctl.conf` with `ke1_mlkem768`/`x25519-ke1_mlkem768` proposals.
      When the opt-in is false, classify IPsec `contained` and document
      the gap — do not install pkgsrc-wip 5.7.1.
   c. **WireGuard/rosenpass:** rosenpass is unpackaged → when
      `pqc_netbsd_rosenpass_source: true`, source-build it (cargo/rust
      toolchain via pkgin as needed, `creates:`-guarded) and wire the
      wg+rp service pair; otherwise document the OOB PresharedKey
      procedure (generate PSK out-of-band, distribute via vault,
      `wgconfig`/`wg` `PresharedKey` per peer) in the platform doc and
      mark the surface `contained`/`hybrid` accordingly.
7. **rc.conf/service conventions:** all enablement through
   `/etc/rc.conf` `lineinfile` (or `sysrc` when present) + `service(8)`
   via the `service` module; all restarts handler-driven; no
   mid-play restarts of sshd; every handler preceded by a config
   validation task (`sshd -t`, `nginx -t`, etc.).
8. **Package management:** `pkgin` for binary packages via the
   `community.general.pkgin` module (declare it in `meta/main.yml`/
   `galaxy` requires; guarded `pkg_add`/`pkg_info` `command` calls with
   `creates:`/`changed_when` only as fallback — FreeBSD's `pkgng`
   module does NOT manage NetBSD pkgin); version-floor *checks*
   register facts, they do not upgrade the base OS.
   Never run `pkgin upgrade`/`sysupgrade` implicitly.
9. **Idempotency & safety:** module-over-shell; `changed_when: false` on
   probes; `creates:` on builds; `--check`/`--diff` safe; `backup: true`
   on every file mutation; no secrets in repo (PSKs via vault per
   AGENTS.md rule 8). The role is a no-op when `pqc_enabled: false` or
   `pqc_policy_enabled: false` and honors `pqc_dry_run` (detect/report
   only, zero mutations) per shared-context rule 11.
10. **Verify-role contract:** populate `pqc_platform_facts` per surface
    (`tls`, `ssh`, `ipsec`, `wireguard`) with `classification`,
    `negotiated_check_cmd`, `floor_met`, and on 10.x an explicit
    `openssl30_provider_path` field — consumed uniformly by `roles/verify`
    (prompt 70) and `scripts/pqc-report.sh`; register `pqc_status`
    (platform readiness enum, shared-context rule 12), merge findings into
    `pqc_verify_results.policy`, and expose `pqc_policy_findings`
    (normalized finding dicts) per the same rule.
11. **Docs** (`docs/platform-netbsd.md`): release matrix table
    (11.x / 10.x × TLS, SSH, IPsec, WG+rosenpass — default-on vs
    pkgin/provider vs source-build vs contained), the **base-vs-pkgsrc
    sshd decision box**, the **racoon containment box** (never configure,
    why, how to disable), strongSwan source-build procedure summary,
    `PREFER_PKGSRC` warning box, manual verification commands
    (`openssl s_client -groups <hybrid-group> -tls1_3 -connect` — the
    group must exist in the *client's* OpenSSL: `x25519_mlkem768` via
    oqsprovider on 10.x, `X25519MLKEM768` native on 11.x/≥3.5;
    `openssl list -providers`, `openssl list -tls-groups -tls1_3`
    (≥3.5 only — `openssl list -kem-algorithms` on 3.0), `sshd -T -C
    user=root,host=x,addr=1.2.3.4 | grep -i kex`, `ssh -v host 2>&1 |
    grep 'kex: algorithm'`, `swanctl --list-sas`), rollback per change,
    and a Testing section (delegated-driver molecule skeleton + Vagrant
    `generic/netbsd10` box + manual VM/cloud image for 11.x — no
    published Vagrant box exists for it; testinfra assertion list
    mapped to requirements).
12. **AGENTS.md compliance:** hybrid-by-default; `pqc_experimental` gate
    for non-standard oqsprovider algorithms; all `pqc_netbsd_*` vars
    commented in `defaults/main.yml`; tags `tls`, `ssh`, `vpn`,
    `inventory`, `verify`, `contain`, `pure_pqc`; README `Rollback`.

## Acceptance criteria

- `ansible-lint`/`yamllint` clean; role parses under `--syntax-check`;
  `--check --diff` is a no-op on an already-correct 11.x host.
- On a NetBSD 11 VM, post-run `sshd -T` shows mlkem first and
  `openssl list -tls-groups -tls1_3` shows `X25519MLKEM768`.
- On a NetBSD 10 VM with defaults, the role installs oqs-provider,
  activates the provider in `/etc/openssl/openssl.cnf` (verifiable via
  `openssl list -providers`), pins sntrup761-first `KexAlgorithms`, and
  registers SSH as `hybrid` — without touching base sshd's service state.
- With `pqc_netbsd_pkgsrc_sshd: true`, a parallel pkgsrc sshd validates
  and runs on the alternate port while base sshd stays up (verified via
  `service sshd status` + `ssh -p <alt> -v` probe showing mlkem).
- A host with `racoon=YES` produces a `contained` IPsec surface entry and
  no racoon config is ever written; with `pqc_netbsd_disable_racoon`
  the flag is removed through a handler.
- No task installs pkgsrc-wip strongSwan 5.7.1 or runs pkgin
  upgrades/base-OS upgrades implicitly.
- `docs/platform-netbsd.md` matrix matches digest §6 rows exactly
  (3.0.21 / 3.5.7+ / OpenSSH 9.6 / 10.3/10.6, oqs-provider 0.10.0,
  racoon-dead-2014, strongSwan 5.7.1-too-old).

## Out of scope

- NetBSD base OS upgrades (sysinst/sysupgrade) — report floors only.
- Bulk pkgsrc rebuilds (`PREFER_PKGSRC` staging is opt-in lines only).
- Writing a NetBSD crypto-policies framework — policy is config-file
  level, documented as such.
- DNSSEC, Kerberos/PKINIT internals, Wi-Fi supplicants.
- cgd(4)/ZFS at-rest encryption — symmetric, doc note only.
- Firewall rule management beyond documenting rp+wg UDP port needs.
- TLS certificate issuance / PKI (owned by the PKI prompt).
- NetBSD -current specifics beyond noting 11.x line coverage.
- Any non-NetBSD platform.
