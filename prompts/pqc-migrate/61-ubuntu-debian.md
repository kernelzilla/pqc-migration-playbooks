---
name: 61-ubuntu-debian
order: 61
depends_on: [00-shared-context, 10-inventory]
delivers: [roles/platform_debian/, playbooks/platform.yml, docs/platform-debian-family.md]
---

# Debian/Ubuntu platform layer — PQC without crypto-policies

## Objective

Build the platform/policy role for the Debian family: Ubuntu 24.04 LTS,
25.10, 26.04 LTS and Debian 12 (bookworm), 13 (trixie), 14 (forky,
testing). This family has **no crypto-policies framework** — the levers
are `openssl.cnf` provider/group configuration, package versions
(including backports), and per-application configuration. The role must
verify-and-enforce PQC defaults on new releases, build the missing
provider pieces on old LTS releases, audit away classical-curve pins,
and honestly report the GnuTLS gap instead of faking coverage.

## Context and facts

Read `docs/pqc-research-digest.md` fully before writing any code — §6
(distro matrix), §5 (upstream baselines) and §7 (operational gotchas)
are authoritative. Follow `AGENTS.md` (never strand the operator, hybrid
by default, idempotent, detect-before-configure, backup everything,
verify-don't-assume). Shared conventions (`pqc_` prefix, tags, collection
layout) come from `00-shared-context`; inventory facts from
`10-inventory`.

Verified facts (digest §6, Dec 2026):

| Release | OpenSSL | OpenSSH | GnuTLS | PQC reach |
|---|---|---|---|---|
| Ubuntu 24.04 (noble) | 3.0.13 | 9.6p1 | 3.8.3 | SSH sntrup761 only; TLS **no** native PQC |
| Ubuntu 25.10 | 3.5.3 | 10.0p1 | 3.8.9 (no backend) | TLS+SSH default-on |
| Ubuntu 26.04 LTS | 3.5.5 | 10.2p1 | 3.8.12 (no backend) | default-on + non-PQ KEX warning; PQ-only profile "in preparation" |
| Debian 12 (bookworm) | 3.0.2x | 9.2p1 (10.0p1 in bookworm-backports) | 3.7.9 | SSH sntrup761; TLS **no** native PQC (oqsprovider source build possible) |
| Debian 13 (trixie) | 3.5.9–3.5.10 | 10.0p1 | 3.8.9 (no backend) | TLS+SSH default-on |
| Debian 14 (forky) | 3.6.5 | 10.6p2 | 3.8.14 (no backend) | default-on + warning; `ssh-mldsa44-ed25519` default |

- There is **no leancrypto and no liboqs/oqsprovider in the Debian/Ubuntu
  archives** (leancrypto ITP #1109762) → GnuTLS has no usable PQC on this
  family, and TLS PQC on OpenSSL <3.5 requires source builds.
- `bookworm-backports` ships `openssh` `1:10.0p1-7~bpo12+1` →
  mlkem768x25519 default KEX without a dist-upgrade (non-disruptive
  package upgrade of `openssh-client`/`openssh-server` only).
- OpenSSL ≥3.5 already prefers `X25519MLKEM768` and sends both
  X25519MLKEM768 and X25519 shares by default (digest §5) — on
  default-on releases the job is *verify, remove pins, keep fallback*,
  not reconfigure.
- OpenSSH: 9.0 has sntrup761 default; 10.0 makes mlkem768x25519 the
  default; 10.1+ `WarnWeakCrypto` warns on non-PQ KEX; 10.6 enables the
  `ssh-mldsa44-ed25519` composite host signature by default — classical
  signature fallback is `ecdsa-sha2-nistp384`; standalone Ed25519 is
  deprecated (digest §5/§7.5/§7.8).
- Pinned classical curve lists silently kill PQC (digest §7.1):
  nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Curves`, Python
  `set_ecdh_curve()`, Postfix `tls_eecdh_auto_curves`, copied
  `KexAlgorithms` hardening lines. Audit before enabling.
- ClientHello fragmentation (digest §7.2): keep `X25519` in every
  configured group list as fallback.
- oqsprovider 0.12.0 + liboqs 0.16.0 (digest §5): OpenSSL ≥3.0 provider
  adding hybrid groups and composite certs; on OpenSSL 3.5 systems it is
  needed only for composite certs, on <3.5 it is the **only** TLS-PQC
  path.
- apt/debs have no PQ package-signing path upstream (digest §5 RPM row).

## Deliverables

- `roles/platform_debian/` — complete role: `tasks/` (detect → backup →
  apply → verify), `handlers/`, `defaults/main.yml`, `vars/` with one
  file per supported distro/release (`ubuntu-24.04.yml`,
  `ubuntu-25.10.yml`, `ubuntu-26.04.yml`, `debian-12.yml`,
  `debian-13.yml`, `debian-14.yml`), `meta/main.yml`, `templates/` for
  `openssl.cnf` provider stanzas and apt pinning/preferences files,
  `molecule/` scenarios, `README.md` with a `## Rollback` section.
- `playbooks/platform.yml` — **shared file**: create it if absent;
  otherwise merge/extend it — never overwrite or regenerate dispatch
  blocks owned by sibling prompts (60/62). Add the block including
  `platform_debian` when `ansible_os_family == "Debian"`.
- `docs/platform-debian-family.md` — release matrix, no-crypto-policies
  explanation, per-release behavior, oqsprovider build notes, GnuTLS
  containment report format, pinning/unattended-upgrades notes, rollback.

## Requirements

1. **Detect before configure.** Gather `ansible_distribution`,
   `ansible_distribution_version`/`ansible_distribution_release`, and
   installed versions of `openssl`, `openssh-client`,
   `openssh-server`, `libgnutls30`/`gnutls-bin`. Expose
   `pqc_debian_track` ∈ `{"ubuntu-24.04", "ubuntu-25.10",
   "ubuntu-26.04", "debian-12", "debian-13", "debian-14"}` (one value per
   `vars/` file) and `pqc_debian_tls_pqc_capable` (bool:
   true when OpenSSL ≥3.5). Skip-with-warning on untracked releases
   unless `pqc_strict: true`. Populate `pqc_platform_facts` (dict per
   surface — `tls`, `ssh`, `ipsec` — with `classification`,
   `negotiated_check_cmd`, `floor_met`) and append normalized
   `pqc_surfaces[]` entries for `roles/verify` (prompt 70) and
   `scripts/pqc-report.sh`; register `pqc_status` (platform readiness
   enum), merge findings into
   `pqc_verify_results.policy` and expose `pqc_policy_findings` per
   shared-context rule 12.

2. **Default-on releases (Ubuntu 25.10+/26.04, Debian 13/14).**
   Assert-only path: verify `openssl version` ≥3.5, verify
   `openssl list -tls-groups`/`openssl list -kem-algorithms` advertise
   `X25519MLKEM768`/`ML-KEM-768`, and verify `openssl.cnf` does not pin a
   `Groups`/`groups` list that excludes PQC groups. Do not rewrite a
   correct config. When `pqc_openssl_groups` is set by the operator,
   render the `ssl_sect`/`system_default` `Groups` line with
   `X25519MLKEM768` first and `X25519` retained as fallback (digest
   §7.2).

3. **Pinned-curve audit (all releases).** Scan managed service configs
   for classical-curve pins: `ssl_ecdh_curve` (nginx/Apache via
   `SSLOpenSSLConfCmd`), `set_ecdh_curve` (Python), Postfix
   `tls_eecdh_auto_curves`/`tls_eecdh_strong_curve`, `KexAlgorithms`
   lines lacking sntrup761/mlkem. Produce a report; when
   `pqc_fix_pinned_curves: true` (default) remove/comment pins in files
   the role manages (nginx/Postfix/ssh drop-ins) with `backup: true`;
   never rewrite files it does not own — report those instead.

4. **Ubuntu 24.04 (noble).** SSH: verify `ssh -Q kex` offers
   `sntrup761x25519-sha512` (9.6p1 supports it) and that no managed
   `KexAlgorithms` line excludes it — actual sshd config belongs to the
   SSH role; this role asserts capability. TLS: build liboqs 0.16.0 +
   oqsprovider 0.12.0 from source, gated by `pqc_build_oqsprovider`
   (**default `true` on noble — a mutating-by-default, opt-out source
   build**; it is the only TLS-PQC path on this release, consistent with
   the repo's "as many aspects as possible" mission — set it `false` to
   skip builds): install build deps via apt, fetch pinned
   upstream release tarballs/tags with checksum verification, `cmake`
   build/install under `pqc_oqs_prefix` (default
   `/usr/local`), register the provider in `openssl.cnf`
   (`provider_sect` + `activate`, keeping `default` provider active),
   and verify with `openssl list -providers` and
   `openssl list -kem-algorithms`. The provider is registered for the
   standardized hybrid groups only; composite-cert and other
   experimental oqsprovider algorithms remain gated by
   `pqc_experimental: true` (shared-context rule 7). When
   `pqc_build_oqsprovider: false`,
   mark the host `pqc_status: partial` and document the container/sidecar strategy
   (TLS terminator with OpenSSL 3.5 in a sidecar) in the report and docs
   — do not silently claim TLS PQC.

5. **Debian 12 (bookworm).** Enable `bookworm-backports` (managed
   `.list` source + `apt update`), then install
   `openssh-server`/`openssh-client` `1:10.0p1-7~bpo12+1` from
   `-t bookworm-backports` for mlkem768x25519 default KEX — verify with
   `dpkg-query`/`ssh -Q kex` (capability) and `sshd -T`/`ssh -G`
   (effective KEX order). TLS: same oqsprovider source-build path as
   noble, gated by `pqc_build_oqsprovider` (**default `true` on
   bookworm** — mutating-by-default opt-out; the only TLS-PQC path on
   this release). Never run a dist-upgrade; only the named packages move.

6. **Apt pinning and upgrade hygiene.** When backports are used, deploy
   an apt `preferences` pin (e.g. `Pin: release a=bookworm-backports` for
   the `openssh*` packages at priority >500) so the upgraded packages
   cannot be silently downgraded and keep receiving backports updates;
   do **not** `apt-mark hold` (that would block security updates).
   Detect `unattended-upgrades`; warn/report if its origins config would
   skip backports, and ship a documented origins stanza in
   `docs/platform-debian-family.md`.

7. **GnuTLS honesty check.** GnuTLS has no usable PQC on Debian/Ubuntu
   (no leancrypto/liboqs in archive, ITP #1109762). Detect GnuTLS-linked
   daemons (`apt-cache rdepends --installed libgnutls30` plus an
   `ldd`-based scan of running services), register them in
   `pqc_gnutls_services`, and emit a `contain`-tagged report listing each
   affected service as still-classical. The role must never report
   GnuTLS PQC as configured.

8. **Newer-OpenSSH notes.** On OpenSSH ≥10.1 (Ubuntu 26.04, Debian 14)
   surface `WarnWeakCrypto` non-PQ KEX warnings in the report. On
   OpenSSH 10.6 (Debian 14) note the default `ssh-mldsa44-ed25519`
   composite host signature and assert `ecdsa-sha2-nistp384` host keys
   exist as the classical signature fallback, flagging standalone
   Ed25519 keys for rotation (digest §7.5/§7.8).

9. **openssl.cnf safety.** All edits via `blockinfile`/template with a
   role marker and `backup: true` into `pqc_backup_dir`; after editing,
   validate with `openssl list -providers` and `openssl list -tls-groups`
   before declaring success; on validation failure trigger the rollback
   handler restoring the previous `openssl.cnf`.

10. **Never strand the operator.** The role must not restart sshd itself
    (the SSH role owns that), but any openssh package upgrade task must
    be followed by an `sshd -t` validation task and a connectivity note;
    a failed validation triggers the rollback handler that reverts the
    package pin/source change and reports loudly.

11. **Verification (tag `verify`).** Assert per-track:
    `openssl list -providers` shows `oqsprovider` where built;
    `openssl list -kem-algorithms`/`s_client -groups X25519MLKEM768
    -tls1_3` negotiates the group (spin a throwaway local TLS endpoint
    for the probe where packages allow, else document the manual check);
    `ssh -Q kex` contains `mlkem768x25519-sha256` on
    bookworm-backports/25.10+/13+ and `sntrup761x25519-sha512` on noble,
    with `sshd -T`/`ssh -G` confirming the effective first KEX.
    Skip-with-warning (not fail) on incapable components unless
    `pqc_strict: true`.

12. **Tags & hygiene.** `policy` on all tasks plus `tls`, `ssh`,
    `vpn`-adjacent `contain`, `verify`, `pure_pqc` where applicable; all
    vars `pqc_`-prefixed; source-build tasks guarded with `creates:`/
    version checks so re-runs are idempotent; no package removal of
    distro crypto packages ever. The role is a no-op when
    `pqc_enabled: false` or `pqc_policy_enabled: false` and honors
    `pqc_dry_run` (detect/report only, zero mutations).

13. **Molecule.** Scenarios under `molecule/` converging at minimum
    `ubuntu:24.04`, `debian:12`, and `debian:13` (or
    `ubuntu:25.10`+ if images are available): bookworm scenario must
    enable backports and assert `openssh-server` is
    `1:10.0p1-7~bpo12+1` via `dpkg-query` and
    `mlkem768x25519-sha256` shows in `ssh -Q kex`/`sshd -T`;
    default-on scenario asserts the assert-only path makes no changes;
    noble/bookworm verify oqsprovider build tasks are idempotent or skip
    cleanly when builds are disabled in test vars.

14. **Docs.** `docs/platform-debian-family.md` must reproduce the digest
    §6 rows exactly and cover: why there is no crypto-policies lever,
    the per-release behavior table, oqsprovider build/rollback steps,
    the backports+pinning mechanism, the GnuTLS containment report
    format, WarnWeakCrypto/composite-sig notes, and manual verification
    commands.

## Acceptance criteria

- `molecule test` green on the noble, bookworm, and trixie/25.10+
  scenarios; idempotence clean; `--check --diff` reports without
  applying.
- `ansible-lint` and `yamllint` clean.
- On bookworm the converge ends with `ssh -Q kex` listing
  `mlkem768x25519-sha256` and `sshd -T`/`ssh -G` reporting it as the
  effective first KEX, plus an apt pin that survives `apt-get
  --simulate upgrade`.
- On noble with `pqc_build_oqsprovider: false` the role finishes
  `partial` and documents the sidecar path instead of failing or faking
  TLS PQC.
- The GnuTLS report lists at least one real GnuTLS-linked service on a
  stock image (e.g. `gnutls-cli`-linked tools or known daemons) as
  contained/classical.
- On default-on releases the role changes no package and no
  `openssl.cnf` content when everything is already correct.
- Every file mutation has `backup: true`/archive + rollback handler;
  docs match digest §6 versions verbatim.

## Out of scope

- Full nginx/Apache/Postfix/HAProxy TLS role content (service roles own
  it; this role only audits curve pins and guarantees the platform
  crypto layer).
- Detailed sshd config management (SSH role's job — this role only
  guarantees the OpenSSH *version* and capability).
- Making GnuTLS post-quantum on Debian/Ubuntu — impossible today;
  report-only containment.
- PQ package signing for debs — no upstream path exists (digest §5).
- Composite/ML-DSA certificate issuance (PKI role).
- FreeBSD/NetBSD and non-`Debian` OS families.
