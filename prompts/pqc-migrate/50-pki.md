---
name: 50-pki
order: 50
depends_on: [00-shared-context]
delivers: [roles/pki/, playbooks/pki.yml, scripts/pqc-ca.sh, docs/pki-pqc.md]
---
# PKI and certificate post-quantum migration

## Objective

Build the PKI/certificate PQC capability for the `fluxcapacitor.pqc`
collection: an Ansible role plus helper tooling that stands up a
PQC-capable private CA/roots of trust (NSA advisory step 3), drives a
certificate reissuance pipeline (step 4), emits ML-DSA or opt-in
composite certificates via OpenSSL 3.5 / oqsprovider, updates
code/package signing where a PQ path exists, and keeps every private key
out of the repo and under Vault/HSM control.

## Context and facts

Read `docs/pqc-research-digest.md` fully before writing anything; treat it
as the fact baseline. Follow every rule in `AGENTS.md` (detect before
configure, hybrid by default, idempotent, verify negotiated algorithms,
`pqc_` variable prefix, tags `pki`, `verify`, `pure_pqc`, `cnsa2`, and —
critically — **no secrets in the repo**).

Key facts you must get right:

- **NSA "Immediate Actions" (PP-26-4956) step 3**: stand up PQC-capable
  CAs/roots of trust. An interim baseline of **RSA-3072 or P-384** is
  explicitly acceptable while PQ CA tooling matures; step 4 then reissues
  X.509 certs and updates code signing.
- **OpenSSL 3.5+** generates native ML-DSA keys/certs:
  `openssl req -newkey mldsa65 -x509 -nodes -keyout ca.key -out ca.pem
  -subj "/CN=..." -days N` (param sets `mldsa44`/`mldsa65`/`mldsa87`;
  SLH-DSA also available via `slhdsa*`). ML-DSA in X.509 is **RFC 9881**
  (Oct 2025); SLH-DSA in X.509 is **RFC 9909** (Dec 2025).
- **Public trust does NOT exist for PQ certs**: no browser trusts
  ML-DSA or composite certificates publicly; the CA/Browser Forum ballot
  is still being drafted, and Chrome is pursuing Merkle Tree
  Certificates instead. Private ML-DSA trust anchors are accepted in
  Chrome 150+. Therefore every ML-DSA/composite artifact this role
  produces is for **private/test PKI only** — say so loudly and
  repeatedly.
- **Composite/hybrid certs** (`draft-ietf-lamps-pq-composite-sigs-19`):
  IESG-approved Apr 2026, in RFC Editor queue, **NOT an RFC** — OIDs and
  encodings may still shift. Gate everything composite behind
  `pqc_pki_composite: true` (default false) + `pqc_experimental: true`,
  require **oqsprovider ≥ 0.12** on OpenSSL ≥ 3.0 (floor-compliant
  composite key types `rsa3072_mldsa44`, `p384_mldsa65`,
  `p521_mldsa87` — see the deprecation bullet below), and mark all
  composite output clearly experimental in filenames, CN/SAN labels,
  and docs.
- **Reissuance pipeline (step 4)**: inventory existing certs → reissue
  as ML-DSA (or opt-in composite) → distribute/rotate trust anchors.
  Trust-anchor rotation must be additive-then-removal (deploy new anchor
  alongside old, verify, retire old) — never a flag day.
- **Ed25519/EdDSA certs are hard-deprecated** (digest §7.8, repo policy):
  no new standalone-EdDSA issuance anywhere in the pipeline; discovered
  Ed25519/EdDSA certificates — and any classical signature below the
  floor (RSA <3072, ECDSA <P-384) — are flagged `deprecated_signature`
  in findings and prioritized for reissuance (ML-DSA default;
  `secp384r1` interim when relying parties can't consume PQ). Composite
  algs must also meet the floor in their **classical half**: whitelist
  `rsa3072_mldsa44`, `p384_mldsa65`, `p521_mldsa87`; exclude
  `p256_mldsa44`, `ed25519_mldsa44`, `ed448_mldsa87` even though the
  LAMPS draft defines them.
- **Code/package signing**:
  - RPM: RPMv6 multisig + OpenPGP v6/PQC keys; **RHEL 10.1 tech-preview
    `rpmsign`** and `sq key generate --cipher-suite mldsa87 --profile
    rfc9580` (Sequoia `sq`) produce ML-DSA-87 signatures.
  - `.deb`/apt: **no PQ signing path yet** (follows the OpenPGP PQC
    draft; GnuPG 2.5 has composite ML-KEM *encryption* keys via LibrePGP
    but no ML-DSA *signing*) — document, don't fake it.
  - Firmware signing under CNSA 2.0 uses **LMS/XMSS (SP 800-208)**, LMS
    SHA-256/192 recommended — document as guidance, no implementation
    required.
- **CNSA 2.0** requires **ML-DSA-87 only** for signatures at the high end
  (ML-KEM-1024 for KEMs). `pure_pqc`/`cnsa2` profile → `mldsa87`.
  SLH-DSA is explicitly **not** part of CNSA 2.0.
- **S/MIME**: CA/Browser Forum **SMC013** already allows ML-DSA and
  ML-KEM S/MIME certificates — worth documenting as the one public-PKI
  beachhead.
- **Key custody**: CA private keys are generated on-host (or on an HSM),
  never templated into the repo, never committed; support
  `ansible-vault`-encrypted output dirs or external HSM/KMS hooks
  (`pkcs11` engine flags) as the only private-key paths.

## Deliverables

1. `roles/pki/` — complete role per `AGENTS.md` conventions
   (`meta/main.yml`, `defaults/main.yml`, `tasks/` split into
   `detect.yml`, `ca.yml`, `reissue.yml`, `codesign.yml`,
   `trustanchors.yml`, `rollback.yml`, `molecule/` scenario, README with
   `## Rollback` and `## Private-key handling` sections).
2. `playbooks/pki.yml` — applies `roles/pki`, tagged `pki`, honors
   `pqc_strict`, `pqc_experimental`, `pqc_pki_composite`, `pure_pqc`,
   `cnsa2`.
3. `scripts/pqc-ca.sh` — standalone CA bootstrap/issue/verify script
   wrapping the openssl invocations below.
4. `docs/pki-pqc.md` — operator documentation (see below).

## Requirements

1. `roles/pki/tasks/detect.yml` gathers OpenSSL version and provider
   capabilities (`openssl list -signature-algorithms`,
   `-kem-algorithms`, provider list incl. `oqsprovider` presence and
   version), `ansible_distribution`/version facts, and `sq`/`rpmsign`
   availability. OpenSSL <3.5 → skip-with-warning for ML-DSA issuance
   (interim RSA-3072/P-384 CA path still allowed unless `pqc_strict`);
   oqsprovider <0.12 or absent → composite tasks skip even when
   `pqc_pki_composite: true`.
2. `roles/pki/tasks/ca.yml` creates a private CA root (and optional
   intermediate) whose algorithm is selectable:
   `pqc_pki_ca_algorithm: mldsa65` (default), `mldsa87` under
   `pure_pqc`/`cnsa2`, `rsa3072`/`secp384r1` as documented interim
   baseline, `rsa3072_mldsa44`/`p384_mldsa65`/`p521_mldsa87` only when
   `pqc_pki_composite` (composite whitelist is restricted to
   floor-compliant classical halves — `p256_mldsa44` and
   `ed*_mldsa*` are excluded by the deprecation/floor policy). A `pure`/`cnsa2` root (a chain no classical client
   can verify) additionally requires the canonical `pqc_pure_ack: true`
   (shared-context rule 11); without it the role falls back to the
   `mldsa65` default with a warning. Root keys land in
   `pqc_pki_ca_key_dir` (mode `0700`, keys `0600`, owned by
   `pqc_pki_key_owner`), are never copied into the playbook tree, and the
   role asserts at runtime that no generated key path sits under the
   collection/repo directory. **Private/test-PKI scope is enforced, not
   assumed**: the subject template stamps every ML-DSA/composite cert
   with `OU={{ pqc_pki_scope_marker }}` (default `pqc-private-test-pki`),
   the role asserts `pqc_pki_scope == 'private'` (the only supported
   value — any request for public-PKI use fails loudly), and it never
   wires an issued cert into a public-facing service or public trust
   context.
3. `scripts/pqc-ca.sh` implements subcommands `init` (create root+chain),
   `issue` (sign an EE cert from a CSR), `verify` (`openssl verify` +
   `openssl x509 -text` signature-algorithm assertion), and
   `inspect` (print sig alg / OIDs). It must pick the openssl binary
   actually linked (env override `PQC_OPENSSL_BIN`), refuse to run when
   `openssl version` <3.5 for ML-DSA ops, add `-provider` flags when
   composite key types are requested, and always print the actual
   signature algorithm it produced. Exit non-zero on any verification
   mismatch.
4. `roles/pki/tasks/reissue.yml` implements the pipeline: consume a cert
   inventory (from the inventory role's findings or a
   `pqc_pki_cert_inventory` list of `{src_csr_or_cert, cn, san}` entries),
   reissue each as ML-DSA (default) or composite (opt-in), write results
   to `pqc_pki_out_dir`, and emit a machine-readable reissue report
   (JSON) mapping old cert → new cert → algorithm → status. Before
   reissuing, **classify every inventoried certificate's signature
   algorithm**: `Ed25519`/`Ed448`/any EdDSA OID, `RSA <3072`, or
   `ECDSA <P-384` → a `deprecated_signature` finding (with the offending
   cert path/fingerprint, owner, and expiry) and a prioritized reissue
   entry — EdDSA entries are always top-priority since standalone
   Ed25519/EdDSA is hard-deprecated; `secp384r1` is the interim reissue
   target when the relying party cannot consume ML-DSA. Certs meeting
   the floor but still classical → `classical_signature` finding only.
5. `roles/pki/tasks/trustanchors.yml` distributes the new anchor via the
   OS trust store (`update-ca-certificates` on Debian/Ubuntu,
   `update-ca-trust`/`trust anchor` on RHEL/SLES, `certctl` on FreeBSD,
   pkgsrc `mozilla-rootcerts`-style path on NetBSD) **only under explicit
   opt-in** `pqc_pki_distribute_anchor: true` (default `false` —
   installing a private/test-CA anchor into the system trust store is
   always an operator decision), and then in **additive mode
   first**: new anchor installed, old anchor retained, verification task
   confirms both; removal of the classical anchor is a separate task
   gated by `pqc_pki_retire_classical_anchor: true` (default false).
6. `roles/pki/tasks/codesign.yml` implements what exists, documents what
   doesn't: on RHEL ≥10.1 with `pqc_pki_codesign_rpm: true`, generate a
   signing key via `sq key generate --cipher-suite mldsa87 --profile
   rfc9580` and run the tech-preview `rpmsign` flow on a sample artifact;
   emit a documented "no PQ path" finding for `.deb`/apt systems;
   include a docs-only guidance block for LMS/XMSS firmware signing
   (SP 800-208). No signing material is committed; keys go through the
   same vault/HSM custody rules as CA keys.
7. Key custody: every task/script that creates private key material
   enforces `0600`/`0700`, sets `no_log: true` where key content could
   leak into output, supports `pqc_pki_hsm_module` (pkcs11 URI) as an
   alternative backend that skips on-disk key generation entirely, and
   the README documents `ansible-vault encrypt` for any exported key.
   `git grep`-style self-check task (dev-only tag) fails if a PEM `BEGIN
   .*PRIVATE KEY` block is found under the repo.
8. Composite certificates are produced ONLY under both
   `pqc_pki_composite: true` and `pqc_experimental: true`, are stamped
   with an `OU=experimental-composite` (or equivalent marker) in the
   subject template, and a docs note repeats that
   draft-ietf-lamps-pq-composite-sigs is in RFC Editor queue — OIDs may
   shift, certs may need reissuance when the RFC lands.
9. Every issuance task verifies its output: `openssl verify -CAfile
   chain.pem leaf.pem` returns OK **and** `openssl x509 -noout -text`
   shows the expected signature algorithm (`ML-DSA-65`, `ML-DSA-87`, or
   composite OID) — asserted, not assumed.
10. `docs/pki-pqc.md` covers: NSA steps 3–4 mapping; the private/test-PKI
    boundary (no public browser trust, CA/B ballot drafting, Chrome
    Merkle Tree Certs, private anchors OK Chrome 150+); algorithm-choice
    guidance (mldsa65 default vs mldsa87 for CNSA 2.0 vs interim
    RSA-3072/P-384); composite-cert experimental status and OID-shift
    warning; the reissuance pipeline and additive anchor rotation;
    code-signing reality per platform (rpm yes/tech-preview, deb none,
    firmware via SP 800-208); CA/B SMC013 S/MIME note; the
    Ed25519/EdDSA + below-floor deprecation policy and how
    `deprecated_signature` findings drive the reissue queue; and the
    private-key custody policy with vault/HSM examples.
11. `playbooks/pki.yml` honors `--check`/`--diff`, tags work
    (`pki`, `verify`, `pure_pqc`, `cnsa2` — experimental/composite paths
    are gated by the `pqc_experimental`/`pqc_pki_composite` vars, not by
    a tag), and a
    post-task verification block runs `scripts/pqc-ca.sh verify` on at
    least one issued cert, warning (not failing) unless `pqc_strict`.
    The role is a no-op when `pqc_enabled` or `pqc_pki_enabled` is
    `false`, honors `pqc_dry_run`, and registers
    `pqc_verify_results.pki` (CA algorithm, cert counts, verify status)
    plus `pqc_pki_findings`/`pqc_pki_capable` per shared-context rule 12.
12. Molecule scenario `roles/pki/molecule/` bootstraps a CA with
    `scripts/pqc-ca.sh` (using the container's openssl ≥3.5 or skipping
    cleanly), issues a leaf, asserts `openssl verify` output and the
    signature-algorithm string, and proves no private key was written
    outside `pqc_pki_ca_key_dir`/the molecule tmpdir.

## Acceptance criteria

- `yamllint`/`ansible-lint` clean on `roles/pki/` and
  `playbooks/pki.yml`.
- `scripts/pqc-ca.sh init` on an OpenSSL ≥3.5 host produces a root cert
  whose `openssl x509 -noout -text` shows `Signature Algorithm:
  ML-DSA-65` (default), and `verify` exits 0.
- With `pqc_pki_ca_algorithm: mldsa87` the produced cert shows
  `ML-DSA-87`; with `pqc_pki_composite: true` + `pqc_experimental: true`
  on an oqsprovider 0.12+ host a composite cert is produced and labeled
  experimental; without those flags no composite code path executes.
- On OpenSSL <3.5, ML-DSA tasks skip with a clear warning and the
  interim RSA-3072/P-384 CA path still succeeds (unless `pqc_strict`).
- `grep -r "PRIVATE KEY" roles/pki playbooks/pki.yml` finds no embedded
  key material; generated keys are `0600`/`0700` and outside the repo.
- `docs/pki-pqc.md` explicitly states: composite is not an RFC; ML-DSA
  certs are private/test-PKI only; `.deb` has no PQ signing path.
- Trust-anchor distribution is opt-in and additive
  (`pqc_pki_distribute_anchor` default `false`, and
  `pqc_pki_retire_classical_anchor` default `false`); with default vars
  the playbook modifies no OS trust store and all issued certs carry
  the private/test-PKI scope marker.
- An injected Ed25519 (or RSA-2048) cert in `pqc_pki_cert_inventory`
  produces a `deprecated_signature` finding and a top-priority reissue
  entry; an ECDSA P-256 cert likewise; an RSA-3072/P-384 cert produces
  `classical_signature` only. No `p256_mldsa44`/`ed*_mldsa*` composite
  is ever produced, even when composite is enabled.

## Out of scope

- Publicly trusted issuance (ACME, public CAs, CA/B-compliant public
  hierarchy) — impossible for PQ today by definition of the trust gap.
- Browser/MTLS client-cert rollout beyond documenting the anchor
  distribution mechanism.
- HSM vendor-specific integration beyond the `pkcs11` URI hook.
- DNSSEC/Kerberos PKINIT remediation (documented in digest as
  unsolved/lateral — leave to containment).
- CRL/OCSP/CT-log infrastructure for the new CA beyond a documented
  note.
