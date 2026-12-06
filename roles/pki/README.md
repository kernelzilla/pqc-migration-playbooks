# fluxcapacitor.pqc — `pki` role

Private/test PKI post-quantum migration: ML-DSA CA roots (NSA
PP-26-4956 step 3), certificate reissuance pipeline (step 4),
additive trust-anchor distribution, and code-signing paths where they
exist.

> **PRIVATE/TEST PKI ONLY.** No public browser or CA/B Forum trust
> exists for ML-DSA or composite certificates. Every artifact is
> stamped `OU=pqc-private-test-pki` and the role refuses any
> `pqc_pki_scope` other than `private`.

## Algorithm choices

| `pqc_pki_ca_algorithm` | Class | When |
|---|---|---|
| `mldsa65` (default) | PQ | General private PKI |
| `mldsa87` | PQ | `pure_pqc`/`cnsa2` (requires `pqc_pure_ack`) |
| `rsa3072`, `secp384r1` | classical interim | NSA-acceptable baseline while PQ CA tooling matures |
| `rsa3072_mldsa44`, `p384_mldsa65`, `p521_mldsa87` | composite, EXPERIMENTAL | only `pqc_pki_composite` + `pqc_experimental` + oqsprovider >=0.12 |

Composites `p256_mldsa44`/`ed*_mldsa*` are **excluded by policy** —
their classical halves fall below the 384-bit floor even though the
LAMPS draft defines them.

## Reissuance pipeline

`pqc_pki_cert_inventory` entries `{src_csr_or_cert, cn, san, owner,
relying_party_pq}` are classified:

- `deprecated_signature`: Ed25519/Ed448/EdDSA (top priority),
  RSA <3072, ECDSA <P-384
- `classical_signature`: meets the floor but not PQ
- reissue target: `mldsa` default, `secp384r1` when relying parties
  can't consume PQ, composite only when available

A JSON reissue report lands at `pqc_pki_reissue_report`.

## Trust anchors

`pqc_pki_distribute_anchor` defaults `false` — with defaults the role
modifies no OS trust store. When true, the new anchor installs
alongside the classical one (additive, never a flag day) via
`update-ca-certificates` / `update-ca-trust` / `certctl`. Retirement of
the classical anchor is a manual cutover gated by
`pqc_pki_retire_classical_anchor`.

## Private-key handling

- CA and issued keys are generated **on-host** under
  `pqc_pki_ca_key_dir`/`pqc_pki_out_dir` (0700 dirs, 0600 keys,
  `no_log` on generation tasks). They are never templated into the
  repo; a runtime assert rejects key dirs inside the playbook tree.
- `pqc_pki_hsm_module` (pkcs11 URI) redirects the key ceremony to an
  HSM and skips on-disk generation entirely.
- To export key material, encrypt it first:
  `ansible-vault encrypt ca.key` — never commit plaintext keys.
- A dev-only `dev_secrets_scan` tag greps the playbook tree for
  `BEGIN .*PRIVATE KEY` and fails loudly.

## Code signing

- **RPM**: RHEL >=10.1 tech-preview `rpmsign` + `sq key generate
  --cipher-suite mldsa87 --profile rfc9580` (`pqc_pki_codesign_rpm`).
- **deb/apt**: no PQ signing path exists — a `no-pq-path` finding is
  recorded; it is documented, not faked.
- **Firmware**: SP 800-208 LMS/XMSS guidance only.

## Rollback

Anchor files installed by the role are removed and trust stores
refreshed (`rollback.yml` / `Rollback pki` handler or
`pqc_pki_rollback=true`). CA keys and issued certs are intentionally
retained — destroying private keys is a manual custody decision.
Classical anchors are untouched; restore `.bak` copies for any
in-place edits.

## License

Apache-2.0
