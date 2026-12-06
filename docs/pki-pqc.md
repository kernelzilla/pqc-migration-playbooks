# PKI & certificate post-quantum migration — operator guide

## NSA "Immediate Actions" (PP-26-4956) mapping

- **Step 3 — stand up PQC-capable CAs/roots of trust**: `roles/pki`
  `ca.yml` + `scripts/pqc-ca.sh init`. The NSA interim baseline of
  **RSA-3072 or P-384** is explicitly acceptable while PQ CA tooling
  matures (`pqc_pki_ca_algorithm: rsa3072|secp384r1`).
- **Step 4 — reissue X.509 certs, update code signing**:
  `reissue.yml` pipeline + `codesign.yml`.

## The private/test-PKI boundary — enforced, not assumed

**No public trust exists for PQ certificates.** No browser trusts
ML-DSA or composite certs publicly; the CA/Browser Forum ballot is
still being drafted; Chrome is pursuing Merkle Tree Certificates
instead. Private ML-DSA trust anchors *are* accepted in Chrome 150+.

Consequences, enforced by the role:

- `pqc_pki_scope` only accepts `private` — anything else fails loudly.
- Every issued cert carries `OU={{ pqc_pki_scope_marker }}`
  (default `pqc-private-test-pki`); composites additionally get
  `OU=experimental-composite`.
- Trust-anchor distribution is opt-in (`pqc_pki_distribute_anchor`,
  default `false`) and additive-first; with default vars the role
  touches no OS trust store.
- Nothing wires an issued cert into a public-facing service.

## Signature algorithms in X.509

- **ML-DSA in X.509: RFC 9881** (Oct 2025) — param sets `mldsa44`,
  `mldsa65`, `mldsa87` via OpenSSL >=3.5 `openssl req -newkey`.
- **SLH-DSA in X.509: RFC 9909** (Dec 2025) — `slhdsa*` key types.
  SLH-DSA is **not** part of CNSA 2.0.
- **Composite/hybrid certs: NOT an RFC.** `draft-ietf-lamps-pq-composite-sigs`
  was IESG-approved Apr 2026 and sits in RFC Editor queue — **OIDs and
  encodings may still shift**; certs may need reissuance when the RFC
  lands. All composite paths are gated by `pqc_pki_composite` +
  `pqc_experimental` + oqsprovider >=0.12, and labeled experimental.

## Algorithm-choice guidance

| Need | Algorithm |
|---|---|
| Default private PKI | `mldsa65` |
| CNSA 2.0 alignment | `mldsa87` **only** (ML-DSA-87 is the sole CNSA-2.0 signature) — needs `pqc_pure_ack` |
| Tooling can't do PQ yet | `rsa3072` or `secp384r1` interim (NSA baseline) |
| Migration hedge | composite `rsa3072_mldsa44`/`p384_mldsa65`/`p521_mldsa87` (experimental) |

Composites whose classical half is below the floor
(`p256_mldsa44`, `ed25519_mldsa44`, `ed448_mldsa87`) are excluded by
policy even though the LAMPS draft defines them.

## Reissuance pipeline & additive anchor rotation

1. Inventory (from `roles/inventory` findings or
   `pqc_pki_cert_inventory`).
2. Classify each cert's signature: Ed25519/Ed448/EdDSA, RSA <3072,
   ECDSA <P-384 → `deprecated_signature` (EdDSA always top-priority);
   classical meeting the floor → `classical_signature`; both feed a
   machine-readable JSON report.
3. Reissue: ML-DSA default, `secp384r1` when relying parties can't
   consume PQ, composite only when fully enabled.
4. Rotate trust anchors **additively**: install the new anchor
   alongside the old (`update-ca-certificates`, `update-ca-trust`,
   `certctl`, NetBSD `mozilla-rootcerts` path), verify both, and only
   then consider retiring the classical anchor
   (`pqc_pki_retire_classical_anchor` — a manual cutover, never a
   flag day).

## Code-signing reality per platform

| Platform | PQ path? |
|---|---|
| RPM | **Yes (tech-preview)**: RHEL >=10.1 `rpmsign` RPMv6 multisig + `sq key generate --cipher-suite mldsa87 --profile rfc9580` (Sequoia, OpenPGP v6/PQC keys) |
| .deb/apt | **No** — follows the OpenPGP PQC draft; GnuPG 2.5 has composite ML-KEM *encryption* keys via LibrePGP but no ML-DSA *signing*. Documented, not faked. |
| Firmware | SP 800-208 **LMS/XMSS** (LMS SHA-256/192 recommended) — guidance only |

## S/MIME beachhead

CA/Browser Forum **SMC013** already permits ML-DSA and ML-KEM S/MIME
certificates — currently the one public-PKI path where PQ issuance is
sanctioned.

## Ed25519/EdDSA deprecation

Standalone EdDSA is hard-deprecated: no new issuance; discovered
Ed25519/EdDSA certs (and anything below the 384-bit floor) become
`deprecated_signature` findings driving the reissue queue. The sole
Ed25519 exception is the composite `ssh-mldsa44-ed25519` (SSH role).

## Private-key custody

- Keys are generated on-host (`0700`/`0600`, `no_log`) or on an HSM
  via `pqc_pki_hsm_module` (pkcs11 URI) — never in the repo.
- Export only through `ansible-vault encrypt` or the HSM; a dev-only
  `dev_secrets_scan` tag fails the run if a `BEGIN .*PRIVATE KEY`
  block is found under the playbook tree.

## Verification

```sh
scripts/pqc-ca.sh verify -d /path/ca -f /path/ca/leaf.pem
openssl x509 -in ca.pem -noout -text | grep 'Signature Algorithm'
# expect ML-DSA-65 / ML-DSA-87 / composite OID — asserted, not assumed
```

## Out of scope

CRL/OCSP/CT infrastructure for the new CA, publicly trusted issuance,
browser/mTLS client-cert rollout, vendor-specific HSM integration
beyond the pkcs11 hook, DNSSEC/PKINIT (see `docs/containment.md`).
