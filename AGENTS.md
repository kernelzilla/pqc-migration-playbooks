# AGENTS.md — working agreements

## What this repo is

Ansible playbooks, scripts, and collections that convert hosts to
post-quantum cryptography (PQC) by default, non-disruptively, across
Ubuntu, Debian, RHEL/EL, SLES/openSUSE, FreeBSD, and NetBSD.

## Non-negotiable rules for generated content

1. **Never strand the operator.** SSH changes always stage a second
   sshd/instance or validate config (`sshd -t`), keep the existing
   session path working, and verify connectivity before making a PQC KEX
   mandatory. Rollback handlers are mandatory for sshd, TLS, and package
   changes.
2. **Hybrid by default.** Configure hybrid key exchange
   (`X25519MLKEM768`, `mlkem768x25519-sha256`) unless a task is
   explicitly tagged `pure_pqc` / `cnsa2`.
3. **Idempotent.** No `shell`/`command` where a module exists; guard
   non-idempotent commands with `creates:`/checks; support `--check`
   and `--diff`.
4. **Detect before configure.** Roles must gather OpenSSL/OpenSSH/GnuTLS
   versions and OS facts first, and skip-with-warning (not fail) when a
   capability is unavailable — unless `pqc_strict: true`.
5. **Back up every config file** before modification (`backup: true` or
   explicit archive task) and record rollback steps in each role.
6. **Verify, don't assume.** Post-change assertions check negotiated
   algorithms (e.g., `openssl s_client -groups`, `ssh -vvv`/`ssh -Q kex`,
   testssl.sh), not merely config file contents.
7. **Standards only.** Default to NIST-standardized (FIPS 203/204/205,
   SP 800-208) and IETF-standardized (RFC 10024 hybrids, RFC 8784/9242/9370
   IKEv2) mechanisms. liboqs/oqsprovider experimental algs are opt-in via
   `pqc_experimental: true`.
8. **No secrets in the repo.** Vault-encrypt or prompt for private
   material; never commit keys/certs.
9. **Classical fallback floor = 384-bit NIST (CNSA 1.0).** Where RFC
   10024 hybrid groups cannot be used at all (pre-OpenSSL-3.5 libs,
   TLS 1.2-only peers, no PQ protocol path), fall back to
   ECDHE/ECDSA P-384 (`secp384r1`, `ecdh-sha2-nistp384`,
   `ecdsa-sha2-nistp384`), AES-256-GCM, SHA-384, RSA-3072 min — never
   P-256 or smaller. **Standalone Ed25519/EdDSA is hard-deprecated
   entirely**: no new issuance; existing Ed25519 host/user keys are
   flagged for rotation to `ecdsa-sha2-nistp384` (never silently
   deleted — host-key rotation changes host identity). Sole exception:
   the composite `ssh-mldsa44-ed25519`, which embeds Ed25519 by spec.
   `X25519` ECDH is unaffected — it stays in KEX/group fallback lists.
   New classical host/user keys are generated as ECDSA NIST P-384,
   matching upstream OpenSSH's new `ssh-keygen` default (commit
   `5b63da24d393ec5f08ec4371e09b692fc86587a8`, Dec 3, 2026:
   https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8).

## Conventions

- Collection namespace/name: `fluxcapacitor.pqc` (generated under
  `collections/ansible_collections/fluxcapacitor/pqc/`).
- Variable prefix: `pqc_`.
- Tags: `inventory`, `tls`, `ssh`, `vpn`, `pki`, `policy`, `verify`,
  `contain`, `pure_pqc`.
- Support matrix keyed on `ansible_distribution` /
  `ansible_distribution_major_version` / `ansible_os_family`; BSD facts
  via `ansible_distribution` (`FreeBSD`, `NetBSD`).
- Every role ships `meta/main.yml`, `defaults/main.yml`,
  `molecule/` scenario, and a `Rollback` section in its README.

## Verification commands

- Lint: `ansible-lint`, `yamllint`
- Sanity: `ansible-test sanity` (in collection dir)
- Role tests: `molecule test` per role
- Manual PQC checks: `openssl s_client -connect host:443 -groups X25519MLKEM768`,
  `ssh -Q kex`, `ssh -vvv -oKexAlgorithms=mlkem768x25519-sha256 host true`

## Environment setup

See `environment.yaml` for the dev-environment blueprint
(ansible-core, molecule, linting, test deps).
