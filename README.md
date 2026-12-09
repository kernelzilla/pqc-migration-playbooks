# PQC Migration Playbooks

[![ci](https://github.com/kernelzilla/pqc-migration-playbooks/actions/workflows/ci.yml/badge.svg)](https://github.com/kernelzilla/pqc-migration-playbooks/actions/workflows/ci.yml)
[![molecule](https://github.com/kernelzilla/pqc-migration-playbooks/actions/workflows/molecule.yml/badge.svg)](https://github.com/kernelzilla/pqc-migration-playbooks/actions/workflows/molecule.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/v/release/kernelzilla/pqc-migration-playbooks)](https://github.com/kernelzilla/pqc-migration-playbooks/releases)

Ansible playbooks, scripts, and collections to convert hosts to **post-quantum
cryptography (PQC)** by default — as completely and as non-disruptively as
possible.

## Mission

Migrate real production systems off quantum-vulnerable cryptography
(RSA, ECDH, ECDSA, Ed25519/EdDSA, classical DH) onto NIST-standardized
post-quantum algorithms — ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA
(FIPS 205), and approved hybrids — following the most current NSA, NIST,
and CISA guidance, including:

- NSA Cybersecurity Advisory **"Immediate Actions to Push Toward
  Post-Quantum"** (PP-26-4956, December 2026)
- **CNSA 2.0** algorithm suite and transition timelines (FAQ v2.2,
  October 2026; Executive Order 14412)
- **NIST IR 8547** (final, October 2026): quantum-vulnerable algorithms
  deprecated after 2030, disallowed after 2035
- NIST PQC standards: FIPS 203/204/205 (final August 2024); FIPS 206
  (FN-DSA) and HQC (planned FIPS 207) tracked as upcoming
- IETF **RFC 10024** hybrid key exchange for TLS 1.3
  (`X25519MLKEM768` recommended; `SecP384r1MLKEM1024` fully CNSA-aligned)

## Target platforms

| Platform | Releases in scope |
| --- | --- |
| Ubuntu | 24.04 LTS, 25.x, 26.04 LTS+ |
| Debian | 12 (bookworm), 13 (trixie), 14+ |
| RHEL / EL clones | 9.x, 10.x (AlmaLinux, Rocky, Oracle, CentOS Stream) |
| SLES / openSUSE | 15 SP6+, 16, Leap, Tumbleweed |
| FreeBSD | 14.x, 15.x |
| NetBSD | 10.x, -current |

## Conversion scope ("as many aspects as possible")

1. **Cryptographic inventory** — discover where quantum-vulnerable
   algorithms are used (TLS, SSH, IPsec, PKI, code signing, Wi-Fi,
   identity) before touching anything.
2. **TLS stack** — OpenSSL 3.5+ (native ML-KEM/ML-DSA/SLH-DSA providers)
   or oqsprovider; enable hybrid key-exchange groups for nginx, Apache,
   haproxy, and clients; remove weak curves/DH groups.
3. **SSH** — OpenSSH with `mlkem768x25519-sha256` preferred
   (default since OpenSSH 10.0; available since 9.9,
   `sntrup761x25519-sha512` since 9.0).
4. **VPN / IPsec** — IKEv2 post-quantum key exchanges (RFC 8784/9242/9370)
   in strongSwan/libreswan; WireGuard hardened with Rosenpass.
5. **PKI / certificates** — post-quantum and hybrid-capable CA guidance,
   ML-DSA/hybrid certificate issuance where tooling permits.
6. **System-wide policy** — crypto-policies (RHEL/SLES), OpenSSL config,
   GnuTLS, Java/Go/Python defaults.
7. **Containment** — where PQC cannot yet be enabled: document,
   segment, and monitor for weak crypto still in use.

## Design principles

- **Non-disruptive first.** Every change must have a tested rollback,
   prefer hybrid (classical + PQ) over abrupt replacement, and never lock
   an operator out of remote access (SSH changes are staged and verified).
- **Idempotent Ansible.** Roles run repeatedly without drift; check mode
   and `--diff` supported.
- **Standards-only.** Only NIST-standardized or IETF/NSA-specified
   mechanisms are configured by default; experimental code is opt-in.
- **Hybrid during transition.** Hybrid key exchange is the default
   bridging strategy (RFC 10024 for TLS, `mlkem768x25519-sha256` for SSH);
   pure-PQC profiles are provided for high-assurance/CNSA 2.0 targets.
- **384-bit classical floor.** Where RFC 10024 hybrid crypto cannot be
   used at all, the fallback is CNSA 1.0 — ECDHE/ECDSA P-384, AES-256-GCM,
   SHA-384, RSA-3072 minimum — never P-256/EdDSA-only. New classical
   host/user keys default to ECDSA NIST P-384, and **standalone
   Ed25519/EdDSA is hard-deprecated entirely** — existing keys are flagged
   for rotation (sole exception: the composite `ssh-mldsa44-ed25519`;
   `X25519` ECDH is unaffected). This mirrors upstream OpenSSH's new
   `ssh-keygen` default
   ([commit 5b63da24](https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8),
   Dec 3, 2026).
- **Verify everything.** Molecule/integration tests assert negotiated
   algorithms after every conversion, not just configuration presence.

## Usage

Requirements on the controller: `ansible-core >= 2.16` plus the
collections in `requirements.yml`. The wrapper
`scripts/run-playbooks.sh` resolves the repo `.venv` — bootstrapping it
with the pinned toolchain on first run (requires python >= 3.10;
`--no-deps` skips) — installs missing collection requirements, and runs
`ansible-playbook` with the repo `ansible.cfg` — prefer it over
invoking ansible-playbook directly. A system ansible < 2.16 on PATH
is only a last-resort fallback and prints a warning.

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
```

1. **Define targets.** Start from `inventory/localhost` or pass
   `-i`/`PQC_INVENTORY`; scope `pqc_*` variables per host or group.
2. **Dry-run first.** `./scripts/run-playbooks.sh` runs
   `playbooks/site.yml` with `--check --diff` — the documented smoke
   gate; nothing is modified.
3. **Inventory before touching anything.**
   `./scripts/run-playbooks.sh inventory --apply` (findings only), or
   `scripts/crypto-audit.sh` on a host for a read-only scan.
4. **Apply.** `./scripts/run-playbooks.sh site --apply` runs the full
   pipeline (preflight → inventory → policy → tls → ssh → vpn → pki →
   verify → contain). Select phases with `-t` (e.g. `-t tls,verify`),
   limit hosts with `-l`, or run a single domain, e.g.
   `./scripts/run-playbooks.sh ssh --apply -l web1`.
5. **Verify negotiated algorithms** — never trust config files alone:
   `scripts/verify-tls.sh host:443`, `scripts/verify-ssh.sh host`,
   `scripts/verify-vpn.sh`, or directly:
   `openssl s_client -connect host:443 -groups X25519MLKEM768`,
   `ssh -Q kex`, `ssh -vvv -oKexAlgorithms=mlkem768x25519-sha256 host true`.
   `scripts/pqc-report.sh` emits a per-host readiness report (JSON or
   Markdown); run reports are collected under `reports/`.

Key switches: `pqc_profile` (`hybrid` default; `pure_pqc`/`cnsa2`
opt-in), `pqc_strict` (fail instead of skip-with-warning),
`pqc_dry_run` (detect/report mode), `pqc_target_group`,
`pqc_backup_dir`, and the per-domain `pqc_<domain>_enabled` toggles —
see each role's `defaults/main.yml` and README.

## Backup

Nothing is modified without a restorable copy:

- Every config write uses `backup: true`, leaving a timestamped copy
  alongside the original file.
- Before changes, roles archive crypto-relevant config trees into
  `pqc_backup_dir` (default `/var/backups/pqc`) on the managed host —
  e.g. `<distro>-crypto-<epoch>.tgz`.
- Managed changes live in drop-ins wherever the platform allows
  (`/etc/ssh/sshd_config.d/00-pqc.conf`, nginx/Apache/haproxy drop-in
  dirs, openssl.cnf provider stanzas), so the original files remain
  intact and removable as a unit.

## Rollback

Every role ships a tested rollback path (see the `Rollback` section in
each role's README). General mechanisms:

- **Per-domain flag.** `ansible-playbook playbooks/ssh.yml -e
  pqc_ssh_rollback=true` (same pattern for `pqc_tls_rollback`,
  `pqc_vpn_rollback`, `pqc_pki_rollback`, and the platform/contain
  roles, or `--tags rollback`). Rollback removes managed drop-ins,
  re-validates (`sshd -t`, daemon config tests), and reloads services.
- **Handlers.** Failed sshd/TLS/package changes trigger rollback
  handlers automatically during the run.
- **SSH lockout runbook** (from `roles/ssh/README.md`): keep your
  existing session open — the in-use KEX is never removed mid-run —
  then from console or a surviving session:
  `rm /etc/ssh/sshd_config.d/00-pqc.conf && sshd -t && systemctl reload sshd`.
- **Manual restore.** Unpack the matching archive from
  `/var/backups/pqc`, or copy back the timestamped `backup:` siblings.

Host keys and CA material are never silently deleted; key rotation is
a deliberate, audited step.

## Repository layout

```
docs/                  Research notes and guidance references
collections/           Ansible collection(s) (generated)
playbooks/             Top-level playbooks (generated)
roles/                 Standalone roles (generated)
scripts/               Supporting scripts (generated)
```

## Status

Content is complete: inventory, per-platform policy roles, TLS, SSH,
VPN, PKI, verification, and containment roles plus the `kernelzilla.pqc`
collection and orchestrating playbooks. See `docs/` for architecture
and verification guidance.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
