# SUSE platform layer — operator guide

SLE uses the same Fedora-style **crypto-policies** framework as RHEL:
`update-crypto-policies --show|--set`, `.mod` subpolicies under
`/etc/crypto-policies/policies/modules/`, state and back-ends dirs as
on RHEL. Package work uses `community.general.zypper*` /
`zypper_repository` (non-interactive by default).

## Variant/release matrix (digest §6, Dec 2026 — verbatim)

| Release | OpenSSL | OpenSSH | GnuTLS | PQC reach |
|---|---|---|---|---|
| SLES 15 SP6 | 3.1.4 | 9.6p1 | 3.8.x | sntrup761 **default** via crypto-policies; no TLS PQC |
| SLES 15 SP7 | 3.2.3 → 3.5.0 via SUSE-RU-2026:4110-1 | 9.6p1 | 3.8.x | TLS ML-KEM + mlkem768x25519 via crypto-policies update |
| SLES 16.0 / Leap 16.0 (GA Nov 4 2025) | 3.5.0 | 10.0p2 | 3.8.10 + leancrypto | **PQC on by default** (TLS + SSH + GnuTLS) |
| SLES 16.1 (GA Nov 10 2026) | 3.5.x | 10.x | 3.8.x | hybrid ML-KEM + pure ML-DSA default; ML-DSA kernel-module signing; `pqcverification-zypp-plugin` |
| Leap 15.6 | 3.1.x | 9.6p1 | 3.8.x | TLS PQC only via OBS `security:tls` repo (experimental/unsupported community repo; openssl-3 3.5.3) |
| Tumbleweed | 3.5.3 | 10.6p2 | 3.8.13 | full PQC defaults |

## Maintenance-update precondition (SP7)

OpenSSL 3.5.0 reaches SP7 via **SUSE-RU-2026:4110-1**, which also adds
the mlkem768x25519 policy mapping. The role never patches silently:
`pqc_suse_apply_maintenance_patches: true` applies only the minimal
affected set (`openssl-3`, `crypto-policies`, `openssh`) — never a
wholesale `zypper patch`/`up`/`dup`. An unregistered SLES cannot fetch
the advisory; the role runs `SUSEConnect --status-text` read-only and
warns — it never registers.

## Leap 15.6 OBS opt-in

`pqc_suse_leap_obs_tls_repo: true` adds the **experimental,
unsupported** community repo `security:tls` (GPG check stays on),
dist-upgrades `openssl-3` to 3.5.3 from it, then follows the SP7
policy path. Without the flag the host ends `partial`/`contained`.

## Transactional variants

MicroOS, Leap Micro, Aeon, Kalpa manage the root filesystem via
`transactional-update` (read-only root, snapshot boots). Detection is
by mechanism (`transactional-update` binary,
`/etc/transactional-update.conf`, read-only `/` mount) — not name.
The role sets `pqc_status: skipped-transactional` and writes nothing,
even under `pqc_strict`. Procedure: `transactional-update shell`,
apply, exit — changes land in the next snapshot after reboot.

## strongSwan / no-libreswan

- strongSwan >=6.0.4 (RFC 9370 `ke1_mlkem768` /
  `x25519-ke1_mlkem768`): OBS `network:vpn` on SLES/Leap, main OSS repo
  on Tumbleweed — `pqc_suse_strongswan: true` (opt-in).
- **libreswan is dropped on SUSE** — unavailable. Use strongSwan or
  WireGuard+Rosenpass notes instead.

## 16.1 extras (detect/report only)

`pqcverification-zypp-plugin` presence (install via
`pqc_suse_pqc_zypper_plugin`), hybrid-ML-KEM + pure-ML-DSA policy
defaults, ML-DSA kernel-module-signing support.

## Verification

```sh
update-crypto-policies --show
openssl list -kem-algorithms | grep -i ml
openssl list -tls-groups | grep -i mlkem
openssl s_client -connect host:443 -groups X25519MLKEM768 -tls1_3 -brief
ssh -Q kex | grep -E 'mlkem|sntrup761'
sshd -T | grep -i kexalgorithms
gnutls-cli --list | grep -i mlkem          # SLE16 leancrypto path
rpm -q pqcverification-zypp-plugin         # 16.1
swanctl --version                          # >=6.0.0 (opt-in)
```

## Rollback

`update-crypto-policies --set '<previous>'` + restore the tarball under
`pqc_backup_dir`; remove OBS repos (`zypper rr`) and downgrade patched
packages (`zypper in --oldpackage`). Molecule CI covers openSUSE
images (Leap 15.6, Tumbleweed); SLES images require subscriptions —
the SLES tracks are validated via vars/matrix and manual runs.
