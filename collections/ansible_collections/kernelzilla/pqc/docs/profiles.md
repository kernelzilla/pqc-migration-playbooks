# Profiles — hybrid (default), pure, cnsa2

`pqc_profile` selects the migration posture. Default: `hybrid`.

## `hybrid` — default

IETF RFC 10024 hybrid key exchange: classical + PQ component in one
handshake, secure if *either* holds.

- TLS: `X25519MLKEM768` preferred (OpenSSL ≥3.5), fall back through
  `SecP384r1MLKEM1024` where the stack supports it, else classical
  floor.
- SSH: `mlkem768x25519-sha256` (OpenSSH ≥9.9/10.0), `sntrup761x25519-sha512`
  acceptable interim but flagged `non_nist` by the verify role.
- VPN: IKEv2 `addke1=ml_kem_768` (RFC 8784/9242/9370 additional KE).
- Classical floor where no PQ path exists: ECDHE/ECDSA **P-384**,
  AES-256-GCM, SHA-384, RSA-3072 minimum — never P-256 or smaller.
  Standalone Ed25519 is hard-deprecated (sole composite exception:
  `ssh-mldsa44-ed25519`).

## `pure` — opt-in

PQ-only where the stack supports it (`pqc_profile: pure` or
`--tags pure_pqc`; pure-only content is additionally `never`-tagged
so it cannot leak into default runs):

- TLS: `MLKEM1024` / `SecP384r1MLKEM1024`-only groups
- SSH: `mlkem1024nistp384-sha384`-only KEX
- Signatures: ML-DSA-65/87 preferred; ML-DSA-44 where required.

## `cnsa2` — opt-in, end-state profile

CNSA 2.0 end-state configuration:

| algorithm | CNSA 2.0 |
|---|---|
| KEM | ML-KEM-1024 |
| signature | ML-DSA-87 |
| symmetric | AES-256 |
| hash | SHA-384/512 |

Deadlines: new acquisitions prefer-CNSA2 **2027**; equipment that
can't comply phased out by **2030-12-31**; mandated for all protocol
use **2031-12-31**. NIST IR 8547: deprecate-2030, disallow-2035 for
quantum-vulnerable public key. The verify role's `cnsa2_ready` field
reports posture against this table.
