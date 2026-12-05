# flux-capacitor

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

## Repository layout

```
prompts/pqc-migrate/   Expert-authored prompt set used to generate the
                       playbooks, roles, collections, and scripts
docs/                  Research notes and guidance references
collections/           Ansible collection(s) (generated)
playbooks/             Top-level playbooks (generated)
roles/                 Standalone roles (generated)
scripts/               Supporting scripts (generated)
```

## Using the prompt set

`prompts/pqc-migrate/` contains an ordered set of prompts designed to be
fed to an AI agent (or used as human implementation specs) to build the
full content of this repository. See
[`prompts/pqc-migrate/README.md`](prompts/pqc-migrate/README.md).

## Status

Repository initialized. Content generated from the prompt set lands in
stages; see the prompt set README for the build order.
