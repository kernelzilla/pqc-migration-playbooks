---
name: 00-shared-context
order: 0
depends_on: []
delivers: []
---
# Shared context — flux-capacitor PQC migration

## Objective

This file is the **preamble prepended to every other prompt** in
`prompts/pqc-migrate/`. It is not itself a generator: it produces no repo
paths. It fixes the mission, the target OS matrix, the verified fact baseline,
the non-negotiable safety rules, and the naming/variable conventions that every
downstream prompt assumes are already in context.

**Mission (from repo README.md):** convert hosts to post-quantum cryptography
(PQC) by default, as completely and as non-disruptively as possible, using
Ansible playbooks, scripts, and the `fluxcapacitor.pqc` collection. Migration
scope, in execution order:

1. Cryptographic inventory (enumerate TLS, IPsec, SSH, PKI, code signing,
   Wi-Fi, identity crypto before touching anything).
2. TLS stack — OpenSSL 3.5+ native ML-KEM/ML-DSA/SLH-DSA providers (or
   oqsprovider on older bases); hybrid key-exchange groups for servers and
   clients; removal of weak curves/deprecated DH groups.
3. SSH — `mlkem768x25519-sha256` preferred.
4. VPN/IPsec — IKEv2 post-quantum key exchanges (RFC 8784/9242/9370) in
   strongSwan/libreswan; WireGuard hardened with Rosenpass.
5. PKI/certificates — PQC-capable CA guidance; ML-DSA/hybrid issuance where
   tooling permits.
6. System-wide policy — crypto-policies, OpenSSL config, GnuTLS,
   Java/Go/Python defaults.
7. Containment — document, segment, and monitor crypto that cannot yet be
   upgraded.

**Mandatory reading before generating anything:** read
`docs/pqc-research-digest.md` in full — it is the authoritative fact baseline
(verified December 2026) — and obey `AGENTS.md` in full. On any conflict
between training memory and the digest, the digest wins unless a newer primary
source is cited.

## Context and facts

### Target OS matrix

| OS family | Releases in scope | Package manager | Notes on baseline state (digest §6) |
|---|---|---|---|
| Ubuntu | 24.04 LTS, 25.10, 26.04 LTS+ | apt | 24.04: OpenSSL 3.0.13 / OpenSSH 9.6 — no native TLS PQC, sntrup761 SSH only; 25.10: OpenSSL 3.5.3 / OpenSSH 10.0p1, TLS+SSH default-on; 26.04: OpenSSL 3.5.5 / OpenSSH 10.2p1, default-on + non-PQ KEX warning |
| Debian | 12 (bookworm), 13 (trixie), 14+ | apt | 12: OpenSSL 3.0.x / OpenSSH 9.2 (10.0p1 via bookworm-backports); oqsprovider only via source build. 13: OpenSSL 3.5.9–3.5.10 / OpenSSH 10.0p1, default-on. 14: OpenSSL 3.6.5 / OpenSSH 10.6p2 |
| RHEL / EL | 9.x, 10.x (AlmaLinux, Rocky, Oracle, CentOS Stream) | dnf | 9 ≤9.6: sntrup761 via subpolicy only; 9.7+: `update-crypto-policies --set DEFAULT:PQ` opt-in; 10.0: `crypto-policies-pq-preview` + `DEFAULT:TEST-PQ` tech preview; 10.1+: PQC in ALL policies, `DEFAULT:NO-PQ` disables, hybrid works in FIPS; 10.3 adds libreswan 5.4 + liboqs in AppStream |
| SLES / openSUSE | 15 SP6+, 16.x, Leap 16, Tumbleweed | zypper | Fedora-style crypto-policies. 15 SP6: sntrup761 default; SP7: TLS ML-KEM + mlkem768x25519 via maint update (SUSE-RU-2026:4110-1, OpenSSL 3.5.0). SLES/Leap 16.0+: PQC default-on; 16.1 adds pure ML-DSA defaults + ML-DSA kernel-module signing. Tumbleweed: full PQC defaults. No libreswan (dropped); strongSwan 6.0.4 via OBS `network:vpn` |
| FreeBSD | 14.x, 15.x | pkg / ports | 14.x: base OpenSSL 3.0 (EOL upstream Sep 2026 → prefer 15); 14.4: OpenSSH 10.0p2 with mlkem768x25519 default; TLS PQC via `security/openssl-oqsprovider` port. 15.x: OpenSSL 3.5 in base, TLS+SSH default-on, official pkgs link base OpenSSL |
| NetBSD | 10.x, 11.x | pkgsrc / base | 10.x: base OpenSSL 3.0.21 / OpenSSH 9.6, sntrup761 default; PQ via pkgsrc openssh + oqs-provider. 11.x: OpenSSL 3.5.7+ / OpenSSH 10.3–10.6 in base, default-on. Base IKE (`racoon`) is abandoned IKEv1 — flag for containment/replacement |

Support matrix is keyed on `ansible_distribution`,
`ansible_distribution_major_version`, and `ansible_os_family`; BSDs are matched
by `ansible_distribution` (`FreeBSD`, `NetBSD`).

### Verified fact baseline (condensed from `docs/pqc-research-digest.md`)

**Standards and algorithms**

- FIPS 203 **ML-KEM** (final Aug 2024): parameter sets 512/768/1024. NIST
  recommends **ML-KEM-768** as the default parameter set.
- FIPS 204 **ML-DSA** (final Aug 2024): parameter sets 44/65/87.
- FIPS 205 **SLH-DSA** (final Aug 2024): conservative hash-based signatures.
- SP 800-208 **LMS/XMSS**: stateful hash-based firmware signing.
- SP 800-227 (final Sep 2025): PQ/T hybrids allowed, not required.
- FIPS 206 (FN-DSA) and FIPS 207 (HQC) are **not yet published** — track only;
  never configure by default.
- **RFC 10024** (final Aug 2026) hybrid TLS 1.3 groups:
  `X25519MLKEM768` (recommended; codepoint 0x11EC), `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024` (the fully CNSA-aligned hybrid). Pure
  `MLKEM512/768/1024` TLS groups are already usable in OpenSSL 3.5
  (IESG-approved, Informational/"N" IANA marking).
- OpenSSL group-list tuple syntax: `*` = multi-share, `/` = prefer via
  HelloRetryRequest.
- SSH KEX: `mlkem768x25519-sha256` (OpenSSH 9.9+, **default since 10.0**);
  `sntrup761x25519-sha512` (9.0+). Composite host-key signature
  `ssh-mldsa44-ed25519` enabled by default in OpenSSH 10.6 — additive; the
  classical signature fallback is **ECDSA-P384** (standalone Ed25519 is
  deprecated — operational truth 9).
- IKEv2: RFC 9370 multiple key exchanges (ML-KEM rides IKE_INTERMEDIATE /
  IKE_FOLLOWUP_KE after a small classical first KE — IKE_SA_INIT cannot
  fragment); RFC 8784 PPK mixing is the simpler interim. strongSwan syntax:
  `ke1_mlkem768`, `x25519-ke1_mlkem768`. libreswan syntax:
  `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` (hybrid) /
  `kem=ml_kem_768` (pure); PPK since 3.28.
- **CNSA 2.0** (FAQ v2.2, Oct 2026) required suite: AES-256; **ML-KEM-1024
  only**; **ML-DSA-87 only**; SHA-384/512; LMS/XMSS (SP 800-208) for firmware
  signing. SLH-DSA is explicitly NOT in CNSA 2.0. End state is **pure
  ML-KEM-1024 / ML-DSA-87**; hybrids tolerated where protocol/interop demands.
- **Binding CNSSP 15 dates:** Jan 1, 2027 — CNSA 2.0 required in new
  products/services (procurement gate); Dec 31, 2030 — non-CNSA-2.0-capable
  equipment phased out; Dec 31, 2031 — CNSA 2.0 mandated for all protocol use.
- **NIST IR 8547** (final Oct 27, 2026): ALL quantum-vulnerable public-key
  algorithms (RSA, ECDSA, EdDSA, FF/ECC DH & MQV, RSA key transport) at EVERY
  key size **deprecated after 2030**, **disallowed after 2035**. Symmetric
  ≥128-bit primitives need no transition. Federal deadlines (EO 14412 +
  OMB M-26-15): TLS 1.3 required by Jan 2, 2030; HVA/high-impact key
  establishment migrated by Dec 31, 2030; signatures by Dec 31, 2031.
- NSA CSA PP-26-4956 (Dec 2, 2026), six ordered actions: (1) inventory all
  crypto and flag long-lived/mission-critical/internet-facing first;
  (2) TLS → 1.3 with approved PQC or hybrid profiles per RFC 10024, remove
  weaker EC curves/deprecated DH groups, record TLS 1.2 exceptions;
  (3) stand up PQC-capable CAs/roots (RSA-3072 or P-384 baseline);
  (4) reissue certs / re-sign firmware & packages / update code signing;
  (5) apply vendor updates disabling legacy defaults; (6) isolate
  non-upgradable systems + deploy live weak-crypto detection.

**Component version floors**

| Component | Floor | Notes |
|---|---|---|
| OpenSSL | ≥3.5 (Apr 8, 2025) | ML-KEM/ML-DSA/SLH-DSA in default provider; default TLS 1.3 group list prefers `X25519MLKEM768` and clients send X25519MLKEM768+X25519 shares by default. Verify via `openssl list -tls-groups -tls1_3`, `-kem-algorithms`. |
| OpenSSH | 9.9 minimum for mlkem; **10.0 for default-on** | 10.1 adds WarnWeakCrypto on non-PQ KEX; 10.6 enables `ssh-mldsa44-ed25519` by default. ML-KEM code self-contained (no OpenSSL dep). |
| GnuTLS | ≥3.8.9/3.8.10 | ML-KEM hybrids only if built `--with-leancrypto` (3.8.9+, required ≥3.8.10); ML-DSA in TLS ≥3.8.10. No leancrypto in Debian/Ubuntu archives → GnuTLS PQC unusable there. |
| strongSwan | ≥6.0.0 | RFC 9370 multi-KE; ML-KEM via `ml` plugin / Botan ≥3.6 / wolfSSL ≥5.7.4 / AWS-LC ≥1.37; ≥6.0.2 adds OpenSSL 3.5 backend. |
| libreswan | ≥5.4 + NSS ≥3.118.1 | ML-KEM-768/1024 in IKE_SA_INIT/INTERMEDIATE (RFC 9370). |
| oqsprovider | 0.12.0 + liboqs 0.16.0 | Provider for OpenSSL ≥3.0; composite/hybrid certs, extra hybrid groups. Experimental — `pqc_experimental` opt-in only. |
| testssl.sh | ≥3.2 (3.2.3+) | Detects PQ KEMs/ML-DSA, flags missing KEMs. |
| Rosenpass | 0.2.x | PQ handshake feeding WireGuard PresharedKey; needs rp + wg UDP ports. |

**Operational truths (digest §7)**

1. Pinned curve lists silently kill PQC (`ssl_ecdh_curve`, Postfix
   `tls_eecdh_auto_curves`, copied `KexAlgorithms` hardening lines, Python
   `set_ecdh_curve()`) — audit/remove before enabling.
2. Check the **linked library** (`nginx -V`, `ldd mod_ssl.so`), not
   `openssl version` — PQ groups on OpenSSL <3.5 pass configtest but fail at
   service start.
3. ClientHello fragmentation: X25519MLKEM768 share ≈1,216 B → CH spans
   segments; broken middleboxes drop it. **Keep X25519 in group lists** and
   monitor rollout.
4. IKE_SA_INIT can't fragment before auth → ML-KEM (esp. -1024) goes in
   IKE_INTERMEDIATE via `ke1_`/`addke1=` slots.
5. SSH signatures are the frontier: `ssh-mldsa44-ed25519` composite is the
   only deployable PQ SSH signature (sole sanctioned EdDSA use); the
   classical signature fallback is `ecdsa-sha2-nistp384` — standalone
   Ed25519 host/user keys are deprecated and flagged for rotation;
   PuTTY/git forges don't implement composite sigs yet.
6. Hybrid is the correct default; no authority has a deadline to stop hybrid;
   pure profiles serve CNSA 2.0 / high-assurance targets.
7. FIPS: hybrid ML-KEM works in FIPS mode on RHEL 10.1+/SLE 16
   (`SecP256r1MLKEM768`); pure PQC primitives are not yet FIPS-140-3 validated.
8. Disk encryption (LUKS/GELI/ZFS) is symmetric-only → no migration needed;
   Kerberos' symmetric core is safe but PKINIT and TLS directory channels are
   exposed; no DNSSEC validator supports PQ yet.
9. **Classical fallback floor is 384-bit NIST (CNSA 1.0).** Where RFC 10024
   hybrid groups cannot be used at all, fall back to ECDHE/ECDSA P-384
   (`secp384r1`, `ecdh-sha2-nistp384`, `ecdsa-sha2-nistp384`), AES-256-GCM,
   SHA-384, or RSA-3072 minimum — never P-256 or smaller. **Standalone
   Ed25519/EdDSA is hard-deprecated entirely** (no new issuance; existing
   keys flagged for rotation to `ecdsa-sha2-nistp384`; sole exception is
   the composite `ssh-mldsa44-ed25519`; `X25519` ECDH is unaffected and
   stays in KEX fallback lists). NSA explicitly flags EdDSA and
   non-P-384/P-521 curves as replace.
   Upstream OpenSSH switched `ssh-keygen`'s default generated key type to
   ECDSA NIST P-384 on Dec 3, 2026 — reference:
   https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8

## Deliverables

None. This file produces no repo paths; it is prepended to every other prompt
in the set. Its requirements are inherited by all generated artifacts.

## Requirements

The following **non-negotiable rules** apply to every artifact generated by
every prompt in this set (they restate and extend `AGENTS.md`):

1. **Never strand the operator.** SSH changes always stage a second
   sshd/instance or validate config (`sshd -t`), keep the existing session
   path working, and verify connectivity before making a PQC KEX mandatory.
   Rollback handlers are mandatory for sshd, TLS, and package changes.
2. **Hybrid by default.** Configure hybrid key exchange (`X25519MLKEM768`,
   `mlkem768x25519-sha256`, IKEv2 `addke1=`/`ke1_` slots) unless a task is
   explicitly tagged `pure_pqc`/`cnsa2` or `pqc_profile` selects a pure
   profile.
3. **Idempotent.** No `shell`/`command` where a module exists; guard
   non-idempotent commands with `creates:`/checks; support `--check` and
   `--diff`.
4. **Detect before configure.** Roles must gather OpenSSL/OpenSSH/GnuTLS/NSS
   versions and OS facts first, and skip-with-warning (not fail) when a
   capability is unavailable — unless `pqc_strict: true`.
5. **Back up every config file** before modification (`backup: true` or an
   explicit archive task) and record rollback steps in each role's README
   **Rollback** section.
6. **Verify, don't assume.** Post-change assertions check negotiated
   algorithms (`openssl s_client -groups X25519MLKEM768`, `ssh -Q kex`,
   `ssh -v` kex line, `swanctl --list-sas`, testssl.sh), not merely config
   file contents.
7. **Standards only.** Default to NIST-standardized (FIPS 203/204/205,
   SP 800-208) and IETF-standardized (RFC 10024, RFC 8784/9242/9370)
   mechanisms. liboqs/oqsprovider experimental algorithms are opt-in via
   `pqc_experimental: true`.
8. **No secrets in the repo.** Vault-encrypt or prompt for private material;
   never commit keys/certs.
9. **Keep classical fallbacks where interop demands** — X25519 remains in TLS
   group lists (ClientHello fragmentation safety) — unless a pure profile is
   explicitly selected. Where a surface cannot reach RFC 10024 hybrid crypto
   at all, the classical fallback floor is **384-bit minimum** per CNSA 1.0:
   P-384 groups/curves (`secp384r1`, `ecdh-sha2-nistp384`), ECDSA-P384 or
   RSA-3072 signatures, AES-256-GCM, SHA-384. **Standalone Ed25519/EdDSA is
   hard-deprecated entirely**: no new issuance, existing Ed25519 host/user
   keys are flagged for rotation to `ecdsa-sha2-nistp384`, and Ed25519 must
   not be the only classical signature fallback anywhere (sole exception:
   composite `ssh-mldsa44-ed25519`, which embeds Ed25519 by spec; `X25519`
   ECDH is unaffected). New classical host/user keys are generated as
   **ECDSA NIST P-384** (upstream `ssh-keygen` default since Dec 3, 2026:
   https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8).
10. **Naming and layout conventions.**
    - All variables are prefixed `pqc_`.
    - Standard tags: `inventory`, `tls`, `ssh`, `vpn`, `pki`, `policy`,
      `verify`, `contain`, `pure_pqc`, `cnsa2`, `report` (`pure_pqc`/`cnsa2`
      mark profile-specific tasks per rule 2; `report` marks the
      consolidated-report play in `site.yml`).
    - Variable scoping: `pqc_<domain>_*` names for domain roles (e.g.
      `pqc_tls_groups`, `pqc_ssh_composite_sigs`) and `pqc_<platform>_*`
      names for platform opt-ins (e.g. `pqc_rhel_ipsec_backend`,
      `pqc_suse_strongswan`, `pqc_freebsd_strongswan`,
      `pqc_netbsd_strongswan_source`) — platform-scoped variables are
      sanctioned and are documented in the platform prompt that owns them.
    - Collection namespace/name: `fluxcapacitor.pqc`, generated under
      `collections/ansible_collections/fluxcapacitor/pqc/`.
    - Every role ships `meta/main.yml`, `defaults/main.yml`, a `molecule/`
      scenario, and a README with a **Rollback** section.
    - Support-matrix logic keys on `ansible_distribution` /
      `ansible_distribution_major_version` / `ansible_os_family`.
11. **Canonical cross-cutting variables** (defaults shown; every role honors
    these and adds domain-scoped ones):

    | Variable | Default | Meaning |
    |---|---|---|
    | `pqc_enabled` | `true` | Master switch for the whole conversion |
    | `pqc_<domain>_enabled` | `true` | Per-domain switch (`pqc_tls_enabled`, `pqc_ssh_enabled`, `pqc_vpn_enabled`, `pqc_pki_enabled`, `pqc_inventory_enabled`, `pqc_policy_enabled`, `pqc_verify_enabled`, `pqc_contain_enabled`) |
    | `pqc_strict` | `false` | Fail instead of skip-with-warning when a capability is missing |
    | `pqc_dry_run` | `false` | Audit/report-only mode: roles detect and report but make zero changes |
    | `pqc_experimental` | `false` | Allow liboqs/oqsprovider and non-finalized mechanisms |
    | `pqc_profile` | `hybrid` | `hybrid` (default) \| `pure` \| `cnsa2` end-state profile |
    | `pqc_pure_ack` | `false` | Explicit operator acknowledgment required before any role applies a `pure`/`cnsa2` profile that drops classical algorithms (breaks classical-only clients); every pure-profile path checks this gate |
    | `pqc_inventory_dir` | `/var/lib/pqc-inventory` | Writable per-host dir for inventory/audit artifacts |
    | `pqc_report_dir` | `/var/lib/pqc-reports` | Writable per-host dir for conversion/verification reports |
    | `pqc_controller_report_dir` | `reports/` (controller-relative) | Where consolidated reports are fetched on the control node |
    | `pqc_backup_dir` | `/var/backups/pqc` | Central backup/archive dir when `backup: true` is impractical |
    | `pqc_verify_results` | `{}` | Registered dict of per-domain verification results; **every role registers its results here** under its domain key |
    | `pqc_status` | `unmeasured` | Whole-platform readiness roll-up **registered by platform roles** (prompts 60–64), not an operator input; enum: `full` \| `capable` \| `partial` \| `contained` \| `unmeasured` \| `skipped-transactional` — see rule 12 for semantics |
    | `pqc_batch_size` | `30%` | Serial/batch size for rolling conversion plays |
    | `pqc_ssh_batch_size` | `1` | Serial size for the SSH play specifically |
    | `pqc_max_fail_percentage` | `0` | Abort the batch on first failure (safe default) |

12. **Every role registers its verification results** into
    `pqc_verify_results` under a domain key (e.g.
    `pqc_verify_results.tls.negotiated_group`) so the consolidated conversion
    report can consume them. Roles also expose their outcomes as
    domain-scoped facts so sibling roles and the orchestrator can harvest
    them without coupling: `pqc_<domain>_findings` (normalized list of
    finding dicts), `pqc_<domain>_capable` (per-component capability booleans
    — never inferred from CLI versions, always from linked libraries/probes),
    and — for platform policy roles — `pqc_status` (whole-platform readiness
    roll-up: `full` = every in-scope surface PQC-enabled or verified
    default-on; `capable` = all in-scope surfaces can reach PQC but some
    remain operator-opt-in/not enabled; `partial` = at least one surface PQ
    and at least one still classical or skipped; `contained` = nothing
    upgradable — containment/exception records only; `unmeasured` =
    readiness could not be determined; `skipped-transactional` = deliberate
    no-write skip, e.g. transactional/immutable OS variants), plus
    `pqc_platform_facts` (dict per surface — e.g. `tls`, `ssh`, `ipsec`,
    `wireguard` — each carrying `classification`, `negotiated_check_cmd`,
    `floor_met`) and a normalized `pqc_surfaces[]` list that `verify` and
    `contain` consume. Each `pqc_surfaces[]` entry carries the core four
    fields — `service`, `port`/`socket`, `component`, and surface type
    (`tls`, `ssh`, `ipsec`, or `wireguard`) — and may optionally add
    platform-emitted fields such as `classification`, `reason`,
    `recommended_action`, and probe hints; all fields beyond the core four
    are optional. Three classification vocabularies coexist — do not
    conflate them: the inventory role's per-finding `classification`
    (`pqc_native | hybrid_capable | classical_only | quantum_vulnerable |
    symmetric_safe | unknown`); the verify report's per-surface
    `classification` (`pq-ready | hybrid | classical-only | contained |
    unmeasured`, used in `pqc_platform_facts`, `pqc_surfaces[]`, and the
    report's `surfaces[]` schema); and `pqc_status`, the whole-platform
    roll-up defined above. `pqc_surfaces[]` holds platform-reported
    inventory hints only — it is distinct from the verify report's
    `surfaces[]` schema (`name`, `category`, `algorithm`, `classification`,
    `nistQuantumSecurityLevel`, `evidence`, `floor_met`, `remediation`),
    which `roles/verify` produces by folding those hints into probe
    evidence.
13. **Facts in generated artifacts come from the digest.** Comments,
    documentation, and assertion messages that cite versions/algorithms/dates
    must match `docs/pqc-research-digest.md`; a newer primary source may be
    cited inline when upstream has moved on.

## Acceptance criteria

This preamble is accepted when every downstream prompt explicitly assumes it:
each prompt's Requirements reference these rules by number or restate the
relevant ones, use the canonical `pqc_*` variables and tag set, and honor the
OS matrix and fact baseline above. Global acceptance conventions (lint,
idempotency, molecule, negotiated-algorithm verification, Rollback sections)
are defined in `prompts/pqc-migrate/README.md` and apply to all generated
artifacts.

## Out of scope

- Generates no repo artifacts itself.
- Does not restate prompt-specific deliverables — see each numbered prompt.
- Watch-item algorithms (FN-DSA, HQC, composite cert production use, PQ
  DNSSEC) are tracked in the digest and only ever surface as
  `pqc_experimental` opt-ins.
