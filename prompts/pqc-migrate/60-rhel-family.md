---
name: 60-rhel-family
order: 60
depends_on: [00-shared-context, 10-inventory]
delivers: [roles/platform_rhel/, playbooks/platform.yml, docs/platform-rhel.md]
---

# RHEL family platform layer — crypto-policies PQC enablement

## Objective

Build the distro-specific platform/policy role for the RHEL/EL family:
RHEL 9.x and 10.x plus the clones (AlmaLinux, Rocky Linux, CentOS Stream,
Oracle Linux). On this family the single correct lever is the system-wide
**crypto-policies** framework (`update-crypto-policies`). The role must
detect the exact release, choose the correct policy or subpolicy for that
release, apply it non-disruptively, restart only whitelisted services, and
verify negotiated algorithms afterwards. Releases that cannot do TLS PQC
are marked partial and handled as containment — never faked as migrated.

## Context and facts

Read `docs/pqc-research-digest.md` fully before writing any code — §6
(distro matrix) and §7 (operational gotchas) are the authoritative fact
baseline for this task. Follow `AGENTS.md` (never strand the operator,
hybrid by default, idempotent, detect-before-configure, backup everything,
verify-don't-assume). Shared conventions (`pqc_` variable prefix, tags,
collection layout under
`collections/ansible_collections/fluxcapacitor/pqc/`) come from
`00-shared-context`; inventory facts come from `10-inventory`.

Verified facts for this family (digest §6, Dec 2026):

| Release | OpenSSL | OpenSSH | GnuTLS | PQC reach |
|---|---|---|---|---|
| RHEL 9.0–9.6 | 3.2.x | 8.7p1 | 3.8.3 | SSH sntrup761 via subpolicy only; **no** TLS PQC |
| RHEL 9.7 | 3.5.1 | 8.7p1 | 3.8.3 | opt-in `DEFAULT:PQ`; SSH still sntrup761 only |
| RHEL 9.8 | 3.5.x | 8.7p1 + mlkem768x25519 backport (RHBA-2026:18629) | 3.8.10 | opt-in `DEFAULT:PQ`; GnuTLS ML-KEM/ML-DSA covered by policy |
| RHEL 10.0 | 3.5.x | 9.9p1 | 3.8.x + leancrypto | tech preview: `crypto-policies-pq-preview` pkg + `DEFAULT:TEST-PQ` |
| RHEL 10.1+ | 3.5.x | 9.9p1 (10.2 adds NIST hybrids) | 3.8.x | **PQC on in ALL policies**; `NO-PQ` disables; `TEST-PQ` = pure ML-KEM; hybrid works in FIPS |
| RHEL 10.3 | 3.5.9 | 9.9p1 | 3.8.x | + libreswan 5.4 IKEv2 ML-KEM (RFC 9370); liboqs 0.12 in AppStream |

- `update-crypto-policies --set DEFAULT:PQ` exists on 9.7+ and is an
  in-place, non-disruptive change (OpenSSL 3.5.1 ships in 9.7).
  `DEFAULT:TEST-PQ` is the 10.0 tech-preview policy and means *pure*
  ML-KEM on 10.1+. `DEFAULT:NO-PQ` disables PQC on 10.1+.
- Custom subpolicies are `.mod` files in
  `/etc/crypto-policies/policies/modules/`; policy state under
  `/etc/crypto-policies/state/`; generated backends under
  `/etc/crypto-policies/back-ends/`. A `--set` run regenerates all
  back-end configs.
- RHEL 9.x ships OpenSSH 8.7p1: sntrup761 needs a crypto-policies
  subpolicy on ≤9.6; mlkem768x25519-sha256 exists only via the 9.8
  RHBA-2026:18629 backport.
- libreswan ≥5.4 (RHEL 10.3+, requires NSS ≥3.118.1) is the only
  Red-Hat-supported IPsec with ML-KEM; hybrid config is
  `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` — ML-KEM must ride
  IKE_INTERMEDIATE after a small classical first KE (digest §7.3).
  strongSwan is EPEL-only, not supported by Red Hat.
- liboqs 0.12 is in AppStream on 10.3+ (digest §6); oqsprovider comes
  from EPEL or source and is only needed for composite certs (digest §5).
- RHEL 10.1 tech-previews `rpmsign` + `sq` for mldsa87 RPM signing —
  documentation note only; do not automate signing.
- Hybrid `SecP256r1MLKEM768` works in FIPS mode on 10.1+; pure-PQC
  primitives are not FIPS-140-3 validated (digest §7.7).
- No reboot is required after a policy switch, but running daemons keep
  the old policy until restarted.
- EL clones track the same version streams; key on
  `ansible_os_family == "RedHat"` + `ansible_distribution_version`, not on
  `ansible_distribution == "RedHat"`.

## Deliverables

- `roles/platform_rhel/` — complete role: `tasks/` (detect → backup →
  apply → verify split into logical files), `handlers/`,
  `defaults/main.yml`, `vars/` keyed per release stream, `meta/main.yml`,
  `templates/` for `.mod` subpolicy files, `molecule/default/` scenario,
  `README.md` with a `## Rollback` section.
- `playbooks/platform.yml` — **shared file**: create it if absent;
  otherwise merge/extend it — never overwrite or regenerate dispatch
  blocks owned by sibling prompts (61/62). Include `platform_rhel` when
  `ansible_os_family == "RedHat"`, alongside the dispatch blocks for the
  Debian and SUSE roles.
- `docs/platform-rhel.md` — platform documentation: release matrix,
  policy decision table, per-release behavior, service-restart gating,
  FIPS note, IPsec/liboqs/package-signing notes, verification and
  rollback procedures.

## Requirements

1. **Detect before configure.** Gather `ansible_distribution`,
   `ansible_distribution_version`, and installed versions of `openssl`,
   `openssh-server`, `gnutls`, `nss`, `libreswan`, `rpm`,
   `crypto-policies`, plus FIPS state (`/proc/sys/crypto/fips_enabled`
   or `fips-mode-setup --check`). Expose derived facts
   `pqc_rhel_release_track` ∈ `{"9.0-9.6", "9.7", "9.8", "10.0",
   "10.1-10.2", "10.3+"}` (non-overlapping buckets) and
   `pqc_rhel_tls_pqc_capable` (bool). Fail cleanly
   when `update-crypto-policies` is absent, or skip-with-warning unless
   `pqc_strict: true`. Populate `pqc_platform_facts` (dict per surface —
   `tls`, `ssh`, `ipsec` — with `classification`,
   `negotiated_check_cmd`, `floor_met`) and append normalized
   `pqc_surfaces[]` entries so `roles/verify` (prompt 70) and
   `scripts/pqc-report.sh` consume them uniformly; register `pqc_status`
   (platform readiness enum), merge findings into
   `pqc_verify_results.policy` and expose `pqc_policy_findings`
   (normalized finding dicts) per shared-context rule 12.

2. **Policy map variable.** Implement `pqc_rhel_policy` as a per-release
   mapping in `vars/` (overridable from `defaults/main.yml`), defaulting
   to: `9.0–9.6 → CONTAIN` (no PQC policy exists), `9.7/9.8 → DEFAULT:PQ`,
   `10.0 → DEFAULT:TEST-PQ` after preview-package install, `10.1+ →
   assert` (verify the already-enabled default; only run `--set` when the
   operator explicitly requests a change, e.g. `NO-PQ`/`TEST-PQ`).
   `pure_pqc`-tagged runs (or `pqc_profile: pure`/`cnsa2`) select
   `TEST-PQ` (pure ML-KEM) where supported — a classical-breaking policy
   that additionally requires `pqc_pure_ack: true` (shared-context rule
   11) — and refuse it (skip-with-warning) on 9.x and 10.0.

3. **Read before write.** Capture `update-crypto-policies --show` before
   any change into `pqc_rhel_policy_before`; run
   `update-crypto-policies --set <target>` only when current ≠ target
   (string compare including `:MODULE` suffixes). Support `--check`
   (report intended change, apply nothing) and `--diff`.

4. **Backup.** Before any `--set` or `.mod` drop-in, archive
   `/etc/crypto-policies` (policies, state, back-ends) to a timestamped
   tarball under `pqc_backup_dir` (default `/var/backups/pqc` per
   shared-context rule 11) and record the exact restore command
   in the rollback report/handler.

5. **Subpolicy management.** Ship templates for `.mod` files under
   `/etc/crypto-policies/policies/modules/`, driven by a
   `pqc_rhel_subpolicies` list so operators can attach extra modules
   (e.g. `NO-SHA1`) without forking the role. When modules are deployed,
   the `--set` target must include them in `BASE:MOD1:MOD2` order.

6. **RHEL ≤9.6 (contain track).** Never attempt TLS PQC. Deploy only the
   SSH subpolicy enabling `sntrup761x25519-sha512` KEX; set
   `pqc_status: partial`; emit a `contain`-tagged report entry listing
   what remains classical (all TLS/GnuTLS). Document the upgrade path to
   ≥9.7 in the report and in `docs/platform-rhel.md`.

7. **RHEL 9.7/9.8.** Apply `DEFAULT:PQ` (gated by the canonical domain
   switch `pqc_policy_enabled`, default `true`). On 9.8, verify `ssh -Q kex` contains
   `mlkem768x25519-sha256` (RHBA-2026:18629 backport) and note GnuTLS
   3.8.10 policy coverage; on 9.7, verify sntrup761 for SSH and report
   GnuTLS 3.8.3 as still-classical (contain entry).

8. **RHEL 10.0.** Install `crypto-policies-pq-preview` and
   `crypto-policies-scripts` via `dnf`, then set `DEFAULT:TEST-PQ`;
   register and warn that this is a tech-preview feature set.

9. **RHEL 10.1+.** Default path is assert/verify: confirm the active
   policy does not end in `:NO-PQ` and that
   `openssl list -tls-groups` advertises `X25519MLKEM768`. Honor explicit
   overrides: `NO-PQ` (disable, `contain`-tagged, requires
   `pqc_rhel_allow_disable: true`), `TEST-PQ` (pure ML-KEM, tag
   `pure_pqc`). When FIPS mode is on, keep the `SecP256r1MLKEM768`
   hybrid and refuse pure-only policy selection (skip-with-warning).

10. **Service-restart gating.** No reboot. After a policy change, run
    `needs-restarting -s` (or equivalent) to enumerate affected services
    into a report; notify restart handlers **only** for services listed
    in `pqc_rhel_restart_services` (default `[]` — report-only mode).
    Validate `sshd -t` before any whitelisted sshd restart, and keep the
    running session path intact per AGENTS.md rule 1.

11. **IPsec (tag `vpn`).** On 10.3+ when `pqc_rhel_ipsec_backend:
    libreswan` (default `none`):
    assert/install `libreswan` ≥5.4 and `nss` ≥3.118.1; ship a commented
    example conn template using
    `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` (RFC 9370
    IKE_INTERMEDIATE hybrid). `pqc_rhel_epel_strongswan` (default `false`)
    installs strongSwan via EPEL — unsupported path, documented as such.
    Full IPsec configuration lives in the VPN role; this role only
    guarantees package/capability presence.

12. **liboqs / oqsprovider (opt-in).** `pqc_rhel_install_liboqs`
    (default `false`) installs liboqs 0.12 from AppStream on 10.3+;
    oqsprovider (EPEL/source) is installed only when
    `pqc_experimental: true`, for composite-cert use per digest §5.

13. **Package signing (docs only).** `docs/platform-rhel.md` documents
    the RHEL 10.1 `rpmsign` + `sq` mldsa87 tech preview as opt-in/manual;
    the role installs `sq`/`rpm-sign` only when
    `pqc_rhel_pkgsign_preview: true` and never signs anything.

14. **Verification (tag `verify`).** Assert: `update-crypto-policies
    --show` equals the target; `openssl list -kem-algorithms` lists
    `ML-KEM-768`/`mlkem768` on OpenSSL 3.5+ releases;
    `openssl s_client -groups X25519MLKEM768 -tls1_3` negotiates the group
    against a locally started test endpoint (or a documented external
    check when none exists); `ssh -Q kex` capability output plus the
    effective KEX order (`sshd -T | grep kexalgorithms` /
    `ssh -G host | grep kex`) are captured into the report. All assertions skip-with-warning on incapable releases unless
    `pqc_strict: true`.

15. **Clone coverage.** Identical behavior on AlmaLinux, Rocky, CentOS
    Stream, and Oracle Linux; document any clone-specific repo naming in
    vars files. Version parsing must handle `9.10`, `10.0`, etc. as
    `version is version('9.7', '>=')`-style comparisons, not string
    equality.

16. **Tags & hygiene.** Tasks tagged `policy` (always), plus `tls`,
    `ssh`, `vpn`, `verify`, `contain`, `pure_pqc` where applicable; every
    variable `pqc_`-prefixed; no `shell`/`command` where a module exists;
    non-idempotent commands guarded per AGENTS.md rule 3. The role is a
    no-op when `pqc_enabled: false` or `pqc_policy_enabled: false`, and
    honors `pqc_dry_run` (detect/report only, zero mutations).

17. **Molecule.** `molecule/default/` converges on EL9 and EL10
    containers (e.g. `almalinux:9`, `almalinux:10` or UBI images) and
    verifies: policy state after converge, `openssl list -kem-algorithms`
    output on 10.x, second-run idempotence, and check-mode cleanliness.

18. **Docs.** `docs/platform-rhel.md` must match digest §6 versions
    exactly and include: the `pqc_rhel_policy` decision table, subpolicy
    usage, restart-whitelist usage, FIPS hybrid note, libreswan/strongSwan
    section, package-signing preview note, rollback procedure
    (`update-crypto-policies --set <previous>` + tarball restore), and
    the manual verification commands from AGENTS.md.

## Acceptance criteria

- `molecule test` is green on the EL9 and EL10 scenarios; the idempotence
  step is clean; `--check --diff` reports changes without applying them.
- `ansible-lint` and `yamllint` are clean on all generated files.
- On a simulated ≤9.6 host the role finishes `partial`, produces a
  `contain` report, and never claims TLS PQC.
- On 10.1+ with defaults already correct, the role performs **zero**
  policy mutations (assert-only path is demonstrable).
- Every file/policy mutation has a backup and a matching rollback handler
  or documented restore step; the sshd path is validated with `sshd -t`
  before restart.
- `docs/platform-rhel.md` reproduces the digest §6 RHEL rows verbatim in
  its matrix.

## Out of scope

- Per-application TLS hardening (nginx, Apache, Postfix, HAProxy) —
  handled by the service roles; this role only guarantees the platform
  crypto layer.
- Detailed sshd configuration beyond the crypto-policies subpolicy (SSH
  role's job).
- PKI/certificate issuance and composite-cert deployment.
- Actually signing RPMs or generating mldsa87 keys.
- FreeBSD/NetBSD and non-`RedHat` OS families.
- DNSSEC, Kerberos/PKINIT, Wi-Fi, and disk-encryption domains.
