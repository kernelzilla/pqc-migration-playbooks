# RHEL family platform layer — operator guide

The RHEL/EL lever is the system-wide **crypto-policies** framework
(`update-crypto-policies`). One policy switch rewrites all back-end
crypto configs; no reboot is needed, but running daemons keep the old
policy until restarted.

## Release matrix (digest §6, Dec 2026 — verbatim)

| Release | OpenSSL | OpenSSH | GnuTLS | PQC reach |
|---|---|---|---|---|
| RHEL 9.0–9.6 | 3.2.x | 8.7p1 | 3.8.3 | SSH sntrup761 via subpolicy only; **no** TLS PQC |
| RHEL 9.7 | 3.5.1 | 8.7p1 | 3.8.3 | opt-in `DEFAULT:PQ`; SSH still sntrup761 only |
| RHEL 9.8 | 3.5.x | 8.7p1 + mlkem768x25519 backport (RHBA-2026:18629) | 3.8.10 | opt-in `DEFAULT:PQ`; GnuTLS ML-KEM/ML-DSA covered by policy |
| RHEL 10.0 | 3.5.x | 9.9p1 | 3.8.x + leancrypto | tech preview: `crypto-policies-pq-preview` pkg + `DEFAULT:TEST-PQ` |
| RHEL 10.1+ | 3.5.x | 9.9p1 (10.2 adds NIST hybrids) | 3.8.x | **PQC on in ALL policies**; `NO-PQ` disables; `TEST-PQ` = pure ML-KEM; hybrid works in FIPS |
| RHEL 10.3 | 3.5.9 | 9.9p1 | 3.8.x | + libreswan 5.4 IKEv2 ML-KEM (RFC 9370); liboqs 0.12 in AppStream |

EL clones (AlmaLinux, Rocky, CentOS Stream, Oracle Linux) follow the
same streams; dispatch keys on `ansible_os_family == "RedHat"` +
`ansible_distribution_version`, never on the distribution name alone.

## `pqc_rhel_policy` decision table

| Track | Default target | Meaning |
|---|---|---|
| 9.0–9.6 | `CONTAIN` | no PQC policy exists; SSH sntrup761 `.mod` subpolicy only, `pqc_status: partial`, `contain` report for TLS/GnuTLS + upgrade path |
| 9.7 / 9.8 | `DEFAULT:PQ` | opt-in PQC policy added in 9.7 (OpenSSL 3.5.1) |
| 10.0 | `DEFAULT:TEST-PQ` | after `crypto-policies-pq-preview` + `crypto-policies-scripts` — tech preview |
| 10.1–10.2 / 10.3+ | `assert` | PQC already on in all policies; zero mutations unless an explicit override is requested |

Overrides: `NO-PQ` (disable; `contain`-tagged; requires
`pqc_rhel_allow_disable: true` + `pqc_rhel_disable_requested`), and
`TEST-PQ` (pure ML-KEM; `pure_pqc`/`pqc_profile: pure|cnsa2` +
`pqc_pure_ack`; refused on 9.x/10.0 and under FIPS).

## Subpolicies

`pqc_rhel_subpolicies: [NO-SHA1, ...]` renders `.mod` files into
`/etc/crypto-policies/policies/modules/` and composes the target as
`BASE:MOD1:MOD2` in order.

## Restart gating

After a policy change the role runs `needs-restarting -s` and reports
affected services. Only entries in `pqc_rhel_restart_services`
(default `[]` — report-only) are restarted; sshd is always validated
with `sshd -t` first, keeping the running session path intact.

## FIPS note

`SecP256r1MLKEM768` hybrid works in FIPS mode on 10.1+. Pure-PQ-only
primitives are not FIPS-140-3 validated — pure policy selection is
refused under FIPS with a warning.

## IPsec / liboqs / package signing

- **libreswan** >=5.4 (10.3+, NSS >=3.118.1) is the only Red-Hat-
  supported ML-KEM IPsec:
  `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` with
  `intermediate=yes` (ML-KEM rides IKE_INTERMEDIATE — IKE_SA_INIT
  can't fragment before auth). `pqc_rhel_ipsec_backend: libreswan`.
- **strongSwan** is EPEL-only, unsupported by Red Hat
  (`pqc_rhel_epel_strongswan` documents the path).
- **liboqs 0.12** is in AppStream on 10.3+ (`pqc_rhel_install_liboqs`);
  oqsprovider (EPEL/source) only for composite certs with
  `pqc_experimental`.
- **RPM signing**: RHEL 10.1 tech-previews `rpmsign` + `sq` mldsa87 —
  `pqc_rhel_pkgsign_preview` installs the tools only; the role never
  signs anything.

## Verification

```sh
update-crypto-policies --show                 # == target
openssl list -kem-algorithms | grep -i ml     # ML-KEM-768
openssl list -tls-groups | grep -i mlkem      # X25519MLKEM768
openssl s_client -connect host:443 -groups X25519MLKEM768 -tls1_3 -brief
ssh -Q kex | grep -E 'mlkem|sntrup761'
sshd -T | grep -i kexalgorithms               # effective order
needs-restarting -s                           # services to restart
```

## Rollback

```sh
update-crypto-policies --set '<previous policy>'
tar -C / -xzf /var/backups/pqc/crypto-policies-<epoch>.tgz
```

The role archives `/etc/crypto-policies` (policies + state +
back-ends) before every mutation and records the exact restore command
in `pqc_rhel_rollback_cmd`.
