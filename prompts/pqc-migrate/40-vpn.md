---
name: 40-vpn
order: 40
depends_on: [00-shared-context]
delivers: [roles/vpn/, playbooks/vpn.yml, scripts/verify-vpn.sh, docs/vpn-pqc.md]
---
# VPN / IPsec post-quantum key exchange

## Objective

Build the VPN/IPsec PQC capability for the `fluxcapacitor.pqc` collection:
an Ansible role that migrates IKEv2 daemons (strongSwan, libreswan) to
RFC 9370 multiple-key-exchange ML-KEM hybrids, hardens WireGuard with
Rosenpass-driven rotating PSKs, enforces hybrid PQ TLS groups on
OpenVPN, flags
unsalvageable IKE stacks (NetBSD `racoon`) for containment — all
non-disruptively, with parallel-tunnel validation before cutover and
tested rollback to classical proposals.

## Context and facts

Read `docs/pqc-research-digest.md` fully before writing anything; treat it
as the fact baseline. Follow every rule in `AGENTS.md` (detect before
configure, hybrid by default, idempotent, backup every config, verify
negotiated algorithms, `pqc_` variable prefix, tags `vpn`, `verify`,
`contain`, `pure_pqc`, `cnsa2`).

Key facts you must get right:

- **IKEv2 multiple key exchanges** are standardized in **RFC 9370**
  (`IKE_INTERMEDIATE` exchanges carried over RFC 9242 transport, plus
  `IKE_FOLLOWUP_KE` for CHILD_SA rekey/creation). ML-KEM key material is
  too large for `IKE_SA_INIT`: IKE_SA_INIT **cannot be fragmented before
  authentication**, so a small classical first KE (x25519 / dh19-21)
  completes in IKE_SA_INIT and ML-KEM rides an `IKE_INTERMEDIATE`
  exchange afterwards. This is why configs use `ke1_` / `addke1=` slots.
  `draft-ietf-ipsecme-ikev2-mlkem` (KE IDs 35/36/37) is in the RFC Editor
  queue — the daemon config names below are what operators type today.
- **strongSwan ≥ 6.0.0** implements RFC 9370. swanctl proposal syntax:
  `proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768` — classical KE
  in IKE_SA_INIT plus ML-KEM-768 in the first INTERMEDIATE round.
  `ke2_` = second additional KE round; `ke1_none` marks an additional-KE
  round optional. ML-KEM backend must exist: the bundled `ml` plugin,
  Botan ≥ 3.6, wolfSSL ≥ 5.7.4, AWS-LC ≥ 1.37, or (≥ 6.0.2 only)
  OpenSSL 3.5. Verify with `swanctl --list-sas` → shows `KE1_ML_KEM_768`.
  strongSwan 6.1.0 is in FreeBSD ports; 6.0.4 via OBS `network:vpn` on
  SUSE; EPEL only on RHEL (libreswan is RHEL's supported IPsec).
- **libreswan ≥ 5.4** (Aug 2026) + **NSS ≥ 3.118.1** does RFC 9370.
  Hybrid: `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768`; pure:
  `kem=ml_kem_768`; set `intermediate=yes` when mixing. Packaged in
  **RHEL 10.3**; absent or older everywhere else → skip-with-warning, or
  source-build when `pqc_vpn_build_from_source: true`.
- **RFC 8784 PPK** (postquantum preshared key mixing) is the interim
  fallback for daemons that cannot do RFC 9370: libreswan `ppk=insist`
  (available since 3.28), strongSwan `ppk_id` in swanctl secrets/conn.
  PPK is *not* standardized PQ key exchange — document it as a stopgap.
- **WireGuard's protocol is fixed-classical** (Noise IK, Curve25519).
  The standard mitigation is **Rosenpass** (`net/rosenpass`): a PQ
  handshake daemon (McEliece+Kyber hybrid, v0.2.x) that injects a
  rotating `PresharedKey` into WireGuard every couple of minutes.
  Requires **two UDP ports** (rosenpass's own port + the wg port).
  Packaged: FreeBSD ports (`net/rosenpass` 0.2.3), nixpkgs, Arch, Alpine,
  ALT. **NOT in Debian/Ubuntu main** — ship static-binary install tasks
  there and document the gap. **NetBSD: unpackaged** → source-build task
  or documented skip. Where Rosenpass cannot run at all, provide an
  out-of-band PQ-derived-PSK rotation procedure.
- **OpenVPN** has no PQ code of its own: its TLS layer inherits PQC from
  OpenSSL ≥ 3.5 on *both* ends. Enforce with `tls-groups` (e.g.
  `tls-groups X25519MLKEM768:X25519`). Add a client-compatibility note:
  OpenVPN Connect v3 lagged on Windows — macOS/iOS/Android Connect v3
  builds already ship OpenSSL 3.5, while the Windows v3 client only
  gained an OpenSSL 3.5+ build around Dec 2026 (OpenVPN Access Server
  PQC docs) — so keep hybrid groups so classical-only clients still
  connect.
- **NetBSD**: base `racoon` is abandoned IKEv1 (upstream dead since 2014,
  known issues) — flag it for containment (`tags: contain`), **never
  deploy/configure it**. pkgsrc-wip strongSwan 5.7.1 is too old for RFC
  9370 → source-build strongSwan 6.x or libreswan 5.4+.
- **CNSA 2.0** IKEv2 profile keeps a CNSA 1.0 KE (P-384) fortified by
  **ML-KEM-1024** in INTERMEDIATE. ML-KEM-1024 payloads are ~1.5 KB —
  warn about MTU/path issues and RFC 7383 IKE fragmentation.
- **Non-disruptive rule**: bring up the PQ-capable tunnel *in parallel*
  (or validate proposals against a test conn), verify negotiated KEs,
  then cut over — never edit a live conn in place without a verified
  rollback path to the classical proposal.

## Deliverables

1. `roles/vpn/` — complete role per `AGENTS.md` conventions
   (`meta/main.yml`, `defaults/main.yml`, `tasks/main.yml` dispatching to
   per-implementation task files, `molecule/` scenario, README with a
   `## Rollback` section):
   - `tasks/detect.yml` — version/feature detection for all daemons.
   - `tasks/strongswan.yml` — swanctl PQC proposals + templates.
   - `tasks/libreswan.yml` — `ike=`/`kem=`/`addke1=`/`intermediate=yes`
     and `ppk=` handling.
   - `tasks/wireguard.yml` — Rosenpass install + wg PresharedKey wiring.
   - `tasks/openvpn.yml` — `tls-groups` enforcement.
   - `tasks/racoon.yml` — NetBSD racoon detection → containment flag only.
   - `tasks/rollback.yml` and matching `handlers/main.yml`.
   - `templates/` for swanctl.conf, libreswan conn, wg/rosenpass units.
2. `playbooks/vpn.yml` — applies `roles/vpn`, tagged `vpn`, respects
   `pqc_strict`, `pqc_experimental`, `pure_pqc`/`cnsa2` tags.
3. `scripts/verify-vpn.sh` — standalone verification script (see below).
4. `docs/vpn-pqc.md` — operator documentation (see below).

## Requirements

1. `roles/vpn/tasks/detect.yml` gathers: installed IPsec daemon
   (`strongswan`/`libreswan`/`wireguard`/`openvpn`/`racoon`), daemon
   version, ML-KEM backend availability (`swanctl --list-plugins` or
   package query for `ml`, Botan, wolfSSL, AWS-LC, OpenSSL ≥3.5),
   libreswan NSS version ≥3.118.1, and OS facts. All later tasks gate on
   these facts; nothing configures blind.
2. Version gating: strongSwan <6.0.0 or no ML-KEM backend, libreswan
   <5.4 or NSS <3.118.1, WireGuard without a Rosenpass path →
   `skip-with-warning` via `ansible.builtin.fail` only when
   `pqc_strict: true`, otherwise `assert`-style warning task + `meta:
   end_host`-safe skip. Record every skip in a `pqc_vpn_findings` fact
   list for the report, and expose per-daemon capability booleans as
   `pqc_vpn_capable` per shared-context rule 12.
3. `roles/vpn/tasks/strongswan.yml` renders a swanctl conn template whose
   default proposal is exactly
   `aes256gcm16-prfsha384-x25519-ke1_mlkem768` (variable
   `pqc_vpn_strongswan_proposal`), documents `ke2_` for a second
   INTERMEDIATE round and `ke1_none` optional-round syntax, and offers a
   `pure_pqc`/`cnsa2` variant `aes256gcm16-prfsha384-ecp384-ke1_mlkem1024`
   with an MTU warning comment. Any pure-KE proposal selection
   (`pure`/`cnsa2` profile or `pure_pqc` tag, here and for the libreswan
   `kem=` variant below) additionally requires the canonical
   `pqc_pure_ack: true` acknowledgment (shared-context rule 11); without it
   the role warns and renders only hybrid proposals.
4. `roles/vpn/tasks/libreswan.yml` renders a conn with
   `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` and
   `intermediate=yes` by default (`pqc_vpn_libreswan_ike`) —
   `intermediate=yes` is implicit when only `addkeN=` slots are used
   but required when classical and hybrid proposal sets are mixed in
   one `ike=` list — and a
   `pure_pqc` variant `kem=ml_kem_768`. On libreswan ≥3.28 but <5.4 it
   must offer the RFC 8784 fallback `ppk=insist` gated by
   `pqc_vpn_ppk_fallback: true` (default true), clearly logged as interim.
5. `roles/vpn/tasks/wireguard.yml` installs Rosenpass from the right
   source per-OS (FreeBSD `pkg install rosenpass`, Arch/Alpine/ALT/nix
   package managers, static release binary on Debian/Ubuntu with a
   documented "not in main archive" note, source build or documented skip
   on NetBSD), configures a systemd unit/jail/RC script that runs
   `rosenpass` alongside `wg`, opens **both** UDP ports in firewall tasks,
   and writes the derived key as the peer `PresharedKey`. Firewall tasks
   open **only** the two required UDP ports via additive rules gated by
   `pqc_vpn_manage_firewall` (default true) — never flush or replace the
   existing policy. Verification
   task asserts `wg show <iface> latest-handshakes`/`preshared-keys`
   output contains a PSK. When no Rosenpass path exists, a task named
   `Out-of-band PQ PSK rotation` documents and optionally schedules a
   PSK-rotation procedure instead of failing.
6. `roles/vpn/tasks/openvpn.yml` adds `tls-groups X25519MLKEM768:X25519`
   (variable `pqc_vpn_openvpn_tls_groups`) to server and client configs
   only when the linked OpenSSL is ≥3.5 (check `openvpn --version` output
   and `ldd`, not `openssl version` alone — per digest gotcha #1), and
   keeps a classical group in the list for non-PQ clients (incl. older
   OpenVPN Connect v3 for Windows).
7. `roles/vpn/tasks/racoon.yml` on NetBSD detects a running/enabled
   `racoon`, emits a critical warning ("abandoned IKEv1 daemon — cannot be
   made PQ-safe"), sets a containment flag consumed by `roles/contain`,
   and includes a `pqc_vpn_build_from_source: true` path that builds
   strongSwan 6.x or libreswan ≥5.4 from source. It must never start,
   enable, or "configure" racoon.
8. Non-disruptive cutover: every conn-mutation task (a) backs up the
   config (`backup: true`), (b) validates before cutover where the
   daemon supports it — swanctl surfaces parse errors on
   `swanctl --load-all` (stage against a test conn first, never
   `--load-all --clear` blind), `ipsec checknss` plus
   `ipsec whack --listen`/`addconn` guards for libreswan, daemon
   `-t`/`--test` equivalents — (c) where a
   parallel test tunnel can be brought up (`pqc_vpn_validate_parallel:
   true` default), asserts `swanctl --list-sas`/`ipsec whack --status`
   shows the expected KE before switching the production conn, and
   (d) registers a rollback handler restoring the backed-up config and
   re-loading the daemon.
9. `handlers/main.yml` provides per-daemon reload handlers
   (`swanctl --load-all`, `ipsec restart`/`whack`, `wg syncconf`,
   openvpn restart) and rollback handlers; no handler restarts an IPsec
   daemon unconditionally on unrelated changes.
10. `scripts/verify-vpn.sh` is POSIX-ish bash, accepts a host/iface
    argument set, exits non-zero on failure, and checks:
    `swanctl --list-sas` contains `KE1_ML_KEM_768` (or `_1024` under
    `pure_pqc`), `ipsec whack --status`/`ipsec status` shows a negotiated
    `ML_KEM_768`/`ML_KEM_1024` additional KE (or an active `ppk`),
    `wg show` reports a live
    `preshared key` and recent handshake, and `openvpn`/`s_client`
    reports a negotiated `X25519MLKEM768` group where applicable. Each
    check must be individually skippable via flags and print PASS/FAIL
    lines suitable for CI.
11. `docs/vpn-pqc.md` covers: the RFC 9370 INTERMEDIATE rationale (why
    ML-KEM can't go in IKE_SA_INIT), the per-daemon version matrix and
    per-OS packaging gaps (RHEL 10.3 libreswan; EPEL strongSwan; OBS
    `network:vpn`; FreeBSD ports; Debian/Ubuntu rosenpass static binaries;
    NetBSD source-build), RFC 8784 PPK as interim fallback, WireGuard +
    Rosenpass two-port and rotation model with the out-of-band PSK
    alternative, OpenVPN `tls-groups` + client-compat note, MTU/fragment
    warnings for ML-KEM-1024 and IKE fragmentation (RFC 7383), NetBSD
    racoon containment statement, and a step-by-step rollback procedure
    per daemon.
12. Every changed file header/comments and the docs cite the governing
    standard (RFC 9370/9242/8784, draft-ietf-ipsecme-ikev2-mlkem status)
    and match digest wording — no invented RFC numbers, plugin names, or
    distro versions.
13. `playbooks/vpn.yml` runs the role with `tags: [vpn, verify]`, honors
    `--check`/`--diff`, and includes a post-task block that runs
    `scripts/verify-vpn.sh` and surfaces results — never failing the
    playbook on verification unless `pqc_strict`. The role is a no-op
    when `pqc_enabled` or `pqc_vpn_enabled` is `false`, honors
    `pqc_dry_run` (detect/report only, zero changes), and registers
    `pqc_verify_results.vpn` (per-daemon status + negotiated KEs
    observed) per shared-context rule 12.
14. Molecule scenario `roles/vpn/molecule/` exercises at minimum the
    detection + skip-with-warning path and a strongSwan config-render
    path (mocked or containerized), asserting the rendered proposal
    string and the presence of backup/rollback artifacts.

## Acceptance criteria

- `yamllint` and `ansible-lint` clean on `roles/vpn/` and
  `playbooks/vpn.yml`.
- `ansible-playbook playbooks/vpn.yml --check --diff` completes on a host
  with none of the daemons installed, producing warnings, not failures.
- Rendered swanctl config contains literally
  `aes256gcm16-prfsha384-x25519-ke1_mlkem768`; rendered libreswan conn
  contains `addke1=ml_kem_768` and `intermediate=yes`.
- `scripts/verify-vpn.sh` runs standalone, prints PASS/FAIL per check,
  and exits 2 when invoked on a host with no VPN daemons (all checks
  skipped) while exiting 0/1 on real pass/fail.
- `docs/vpn-pqc.md` states the IKE_SA_INIT fragmentation rationale and
  the RFC 8784 interim status correctly, and never claims racoon can be
  secured.
- A grep of the role finds no hard-coded `command:`/`shell:` use where an
  Ansible module exists, no committed secrets/PSKs, and `backup: true`
  on every template/copy task that mutates daemon config.

## Out of scope

- IPsec stacks other than strongSwan/libreswan/racoon-detection (e.g.
  OpenBSD iked, commercial VPN gateways, cloud VPNs).
- Actually compiling/installing strongSwan or libreswan source builds in
  CI — the `pqc_vpn_build_from_source` tasks exist but Molecule only
  validates their gating logic.
- WireGuard protocol modification or PQ WireGuard forks — Rosenpass is
  the sanctioned approach.
- TLS/web-server PQC (covered by the TLS role) and SSH (SSH role).
- Firmware/code signing and PKI issuance (PKI prompt).
