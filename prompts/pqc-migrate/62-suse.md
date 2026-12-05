---
name: 62-suse
order: 62
depends_on: [00-shared-context, 10-inventory]
delivers: [roles/platform_suse/, playbooks/platform.yml, docs/platform-suse.md]
---

# SUSE platform layer — crypto-policies on SLES, Leap, Tumbleweed

## Objective

Build the platform/policy role for the SUSE family: SLES 15 SP6/SP7,
SLES 16.x, openSUSE Leap 15.6/16.0, and Tumbleweed. SLE uses the same
Fedora-style **crypto-policies** framework (`update-crypto-policies`) as
RHEL, so the role mirrors the `platform_rhel` structure but carries its
own version facts: SLES 15 needs a maintenance-update precondition (or an
opt-in OBS repo on Leap 15.6), while SLES 16 and Tumbleweed already ship
PQC-on defaults that must be asserted rather than changed.
Transactional/immutable variants (MicroOS, Leap Micro, Aeon/Kalpa) are
detected and skipped with documentation, never written to.

## Context and facts

Read `docs/pqc-research-digest.md` fully before writing any code — §6
(distro matrix) and §7 (operational gotchas) are authoritative. Follow
`AGENTS.md` (never strand the operator, hybrid by default, idempotent,
detect-before-configure, backup everything, verify-don't-assume).
Shared conventions (`pqc_` prefix, tags, collection layout) come from
`00-shared-context`; inventory facts from `10-inventory`. Reuse the
task/verify pattern from `platform_rhel` (prompt 60) but keep every
version fact in this file's own `vars/` data — do not import RHEL
version numbers.

Verified facts (digest §6, Dec 2026):

| Release | OpenSSL | OpenSSH | GnuTLS | PQC reach |
|---|---|---|---|---|
| SLES 15 SP6 | 3.1.4 | 9.6p1 | 3.8.x | sntrup761 **default** via crypto-policies; no TLS PQC |
| SLES 15 SP7 | 3.2.3 → 3.5.0 via SUSE-RU-2026:4110-1 | 9.6p1 | 3.8.x | TLS ML-KEM + mlkem768x25519 via crypto-policies update |
| SLES 16.0 / Leap 16.0 (GA Nov 4 2025) | 3.5.0 | 10.0p2 | 3.8.10 + leancrypto | **PQC on by default** (TLS + SSH + GnuTLS) |
| SLES 16.1 (GA Nov 10 2026) | 3.5.x | 10.x | 3.8.x | hybrid ML-KEM + pure ML-DSA default; ML-DSA kernel-module signing; `pqcverification-zypp-plugin` |
| Leap 15.6 | 3.1.x | 9.6p1 | 3.8.x | TLS PQC only via OBS `security:tls` repo (experimental/unsupported community repo; openssl-3 3.5.3) |
| Tumbleweed | 3.5.3 | 10.6p2 | 3.8.13 | full PQC defaults |

- SLE crypto-policies uses the same CLI as RHEL:
  `update-crypto-policies --show|--set`; subpolicy `.mod` files under
  `/etc/crypto-policies/policies/modules/`; state/back-ends directories
  as on RHEL.
- The SP7 precondition is patch currency: OpenSSL 3.5.0 arrives via the
  SUSE-RU-2026:4110-1 maintenance update, which also adds the
  mlkem768x25519 policy mapping. Keep the exact policy/subpolicy name in
  a `vars/` entry taken from the advisory — do not hardcode guesses.
- SLES 16.1 extras to detect/verify (not blindly install):
  `pqcverification-zypp-plugin` presence, the hybrid-ML-KEM + pure
  ML-DSA policy defaults, ML-DSA kernel-module signing support.
- strongSwan ≥6.0.4 (RFC 9370 `ke1_mlkem768`, digest §5): on SLES/Leap
  it comes from the OBS `network:vpn` project (not shipped in the
  SLE/Leap repos); on Tumbleweed it is already in the main OSS repo.
  libreswan does not exist on SUSE (dropped) — document that explicitly.
- SUSEConnect/SCC registration controls which update repos exist; an
  unregistered SLES cannot fetch SUSE-RU-2026:4110-1.
- MicroOS / Leap Micro / Aeon / Kalpa manage the root filesystem via
  `transactional-update` (read-only root, snapshot boots): package and
  config writes through normal tooling are wrong there.
- Zypper semantics: `zypper patch` pulls released patches (the
  non-disruptive currency check), `zypper up` pulls version updates,
  `zypper dup` is for OBS repo switches (Leap 15.6 `security:tls`);
  `community.general.zypper` / `zypper_repository` are the modules.

## Deliverables

- `roles/platform_suse/` — complete role: `tasks/` (detect →
  precondition → backup → apply → verify), `handlers/`,
  `defaults/main.yml`, `vars/` keyed per variant/release
  (`sles-15.6.yml`, `sles-15.7.yml`, `sles-16.yml`, `leap-15.6.yml`,
  `leap-16.0.yml`, `tumbleweed.yml`), `meta/main.yml`, `templates/` for
  `.mod` subpolicies and OBS repo definitions, `molecule/default/`
  scenario, `README.md` with a `## Rollback` section.
- `playbooks/platform.yml` — **shared file**: create it if absent;
  otherwise merge/extend it — never overwrite or regenerate dispatch
  blocks owned by sibling prompts (60/61). Add the block including
  `platform_suse` when `ansible_os_family == "Suse"` (SLES,
  Leap, Tumbleweed all land there).
- `docs/platform-suse.md` — variant/release matrix, maintenance-update
  precondition, OBS repo strategy, transactional-variant note,
  strongSwan section, verification and rollback procedures.

## Requirements

1. **Variant detection first.** Parse `/etc/os-release` (`ID`,
   `ID_LIKE`, `VERSION_ID`) into `pqc_suse_variant` ∈ `{"sles", "leap",
   "tumbleweed", "transactional", "unknown"}` and
   `pqc_suse_track` ∈ `{"15sp6", "15sp7", "16.0", "16.1+", "leap-15.6",
   "leap-16.0", "tumbleweed"}`. Detect transactional systems by presence
   of `transactional-update`, `/etc/transactional-update.conf`, or a
   read-only `/` mount — not by name alone. Populate
   `pqc_platform_facts` (dict per surface — `tls`, `ssh`, `ipsec` — with
   `classification`, `negotiated_check_cmd`, `floor_met`) and append
   normalized `pqc_surfaces[]` entries for `roles/verify` (prompt 70)
   and `scripts/pqc-report.sh`; register `pqc_status` (platform readiness
   enum), merge findings into
   `pqc_verify_results.policy` and expose `pqc_policy_findings` per
   shared-context rule 12.

2. **Transactional variants (MicroOS, Leap Micro, Aeon, Kalpa).**
   Skip-with-doc: change nothing, set `pqc_status: skipped-transactional`,
   and emit a report entry pointing to the documented procedure in
   `docs/platform-suse.md` (transactional-update shell + reboot-driven
   snapshots). When `pqc_strict: true`, still do not write — fail with an
   explanatory message instead.

3. **Registration/repo precondition.** On SLES, run
   `SUSEConnect --status-text` (read-only) and warn — never register —
   when the system is unregistered or the update repos needed for
   SUSE-RU-2026:4110-1 are absent. All repo/package tasks use
   `community.general.zypper*` modules (non-interactive by default —
   equivalent to `zypper --non-interactive`/`-n`).

4. **SLES 15 SP6.** Verify sntrup761 is already the default SSH KEX via
   crypto-policies (`update-crypto-policies --show` + effective KEX
   order from `sshd -T`/`ssh -G`; `ssh -Q kex` for capability);
   OpenSSL 3.1.4 means no TLS PQC — set `pqc_status: partial` and emit a
   `contain` report listing TLS/GnuTLS as classical. Do not install
   third-party OpenSSL on SLES.

5. **SLES 15 SP7.** Precondition task: assert installed `openssl`
   ≥3.5.0; when older (3.2.3 base), the role does **not** patch
   silently — applying the named maintenance update
   (SUSE-RU-2026:4110-1) is gated by
   `pqc_suse_apply_maintenance_patches` (default `false`; opt-in), and
   when enabled it applies only that advisory / the minimal affected
   package set (openssl-3, crypto-policies, openssh) — never a
   wholesale `zypper patch`/`up`/`dup` — then re-asserts.
   If patches are declined or unavailable,
   fall back to the SP6-style `partial`/`contain` outcome and document
   SUSE-RU-2026:4110-1 as the required update. Once OpenSSL ≥3.5.0 is
   present, apply the vendor-provided PQC crypto-policy/subpolicy mapping
   (name held in `vars/sles-15.7.yml` per the advisory) and verify
   `X25519MLKEM768` in `openssl list -tls-groups` plus
   `mlkem768x25519-sha256` in `ssh -Q kex`.

6. **Leap 15.6.** Opt-in only: when `pqc_suse_leap_obs_tls_repo: true`
   (default `false`), add the OBS `security:tls` repo
   (`zypper_repository` with GPG check enabled — an experimental,
   unsupported community repo; warn as such), `zypper dup --from`
   that repo for openssl-3 to 3.5.3, then follow the SP7 policy path.
   Default path without the flag = `partial`/`contain` plus a doc
   pointer.

7. **SLES 16.0 / Leap 16.0 / Tumbleweed.** Assert-only: verify the
   active crypto-policy already enables PQC,
   `openssl list -kem-algorithms` lists ML-KEM,
   `openssl list -tls-groups` advertises `X25519MLKEM768`, and
   `sshd -T`/`ssh -G` report `mlkem768x25519-sha256` as the effective
   first KEX (`ssh -Q kex` for capability). On SLE 16 also
   verify a GnuTLS path (e.g. `gnutls-cli --list` / priority-string
   check for ML-KEM groups, since 3.8.10+leancrypto covers it). Make no
   changes when all assertions pass.

8. **SLES 16.1 extras.** Detect and report: hybrid ML-KEM + pure ML-DSA
   availability in the default policies, `rpm -q pqcverification-zypp-plugin` presence (install
   only when `pqc_suse_pqc_zypper_plugin: true`, default `false`), and
   ML-DSA kernel-module signing support — all as verified facts in the
   report, never assumed.

9. **Crypto-policy operations.** Same pattern as `platform_rhel`:
   capture `update-crypto-policies --show` before changes, archive
   `/etc/crypto-policies` to `pqc_backup_dir`, deploy `.mod` files under
   `/etc/crypto-policies/policies/modules/` from `pqc_suse_subpolicies`,
   `--set` only on drift, restart only `pqc_suse_restart_services`
   whitelist entries (default `[]`, report-only) after `sshd -t`
   validation where sshd is whitelisted. Policy map variable:
   `pqc_suse_policy` per track in `vars/`, overridable in `defaults/`.

10. **strongSwan (tag `vpn`).** When `pqc_suse_strongswan: true`
    (default `false`), install strongSwan ≥6.0.4 — adding the OBS
    `network:vpn` repo (`zypper_repository`, GPG check on) on SLES/Leap,
    or using the main OSS repo on Tumbleweed; verify `swanctl --version`
    and note the
    `ke1_mlkem768`/`x25519-ke1_mlkem768` proposal syntax in docs.
    State clearly that libreswan is unavailable on SUSE (dropped) —
    suggest strongSwan or Rosenpass notes in docs instead of failing.

11. **Zypper/rpm correctness.** No `shell`/`command` for package work —
    use `community.general.zypper`, `zypper_repository`, `rpm` module or
    `package_facts`; repo adds are idempotent (name-based), GPG keychecks
    stay enabled; `--check` mode reports intended installs/patches
    without executing them.

12. **Verification (tag `verify`).** Assert per track:
    `update-crypto-policies --show`, `openssl list -kem-algorithms`,
    `openssl s_client -groups X25519MLKEM768 -tls1_3` against a local
    probe endpoint where possible, `ssh -Q kex`, plus the 16.1
    detect-items. All assertions skip-with-warning on incapable tracks
    unless `pqc_strict: true`.

13. **Tags & hygiene.** `policy` on all tasks plus `tls`, `ssh`, `vpn`,
    `verify`, `contain`, `pure_pqc` where applicable; every variable
    `pqc_`-prefixed; every mutation backed up with a matching rollback
    handler (`update-crypto-policies --set <previous>` + tarball restore,
    `zypper` repo removal for OBS adds). The role is a no-op when
    `pqc_enabled: false` or `pqc_policy_enabled: false` and honors
    `pqc_dry_run` (detect/report only, zero mutations).

14. **Molecule.** `molecule/default/` converges on
    `opensuse/leap:15.6` and `opensuse/tumbleweed` containers (SLES
    images require subscriptions — document that CI covers the openSUSE
    side and SLES tracks are validated by the vars/matrix and manual
    runs); verify assertions on Tumbleweed's default-on path and the
    Leap 15.6 opt-in path (repo flag off → `partial`; on → openssl
    3.5.3).

15. **Docs.** `docs/platform-suse.md` must reproduce the digest §6 SUSE
    rows exactly and cover: variant matrix, the SP7 patch precondition
    (SUSE-RU-2026:4110-1), the Leap 15.6 OBS `security:tls` opt-in
    (experimental/unsupported community repo), the
    transactional-variant procedure, strongSwan-via-OBS and the
    no-libreswan note, SUSEConnect caveats, rollback, and verification
    commands.

## Acceptance criteria

- `molecule test` green on Leap 15.6 and Tumbleweed scenarios;
  idempotence clean; `--check --diff` reports without applying.
- `ansible-lint`/`yamllint` clean.
- On a mocked transactional system the role writes nothing and reports
  `skipped-transactional` with the doc pointer.
- On Tumbleweed/SLE-16-equivalent defaults the role performs zero
  mutations (assert-only path demonstrable).
- Leap 15.6 with the OBS flag unset ends `partial` with a doc pointer;
  with it set, openssl ends ≥3.5.3 and policy verification passes.
- strongSwan tasks only run under `pqc_suse_strongswan: true` and use
  OBS `network:vpn` on SLES/Leap (the main OSS repo on Tumbleweed); no
  libreswan task exists.
- `docs/platform-suse.md` reproduces the digest §6 SUSE rows verbatim.

## Out of scope

- Writing to transactional/immutable variants — detection +
  documentation only.
- SCC/SUSEConnect registration or entitlement changes.
- Detailed sshd config (SSH role) and per-app TLS hardening (service
  roles).
- Full strongSwan conn/IPsec policy configuration (VPN role) — this role
  only guarantees package/capability presence.
- PKI/certificate issuance; kernel-module signing operations (16.1 item
  is detect/report only).
- FreeBSD/NetBSD and non-`Suse` OS families.
