# Debian/Ubuntu platform layer — operator guide

## Why there is no crypto-policies lever

RHEL/SLE centralize crypto defaults in the `crypto-policies` framework;
Debian/Ubuntu **do not**. PQC defaults here are expressed through
`openssl.cnf` provider/group configuration, package versions (including
backports), and per-application config. This role is that policy layer.

## Release matrix (digest §6, Dec 2026 — verbatim)

| Release | OpenSSL | OpenSSH | GnuTLS | PQC reach |
|---|---|---|---|---|
| Ubuntu 24.04 (noble) | 3.0.13 | 9.6p1 | 3.8.3 | SSH sntrup761 only; TLS **no** native PQC |
| Ubuntu 25.10 | 3.5.3 | 10.0p1 | 3.8.9 (no backend) | TLS+SSH default-on |
| Ubuntu 26.04 LTS | 3.5.5 | 10.2p1 | 3.8.12 (no backend) | default-on + non-PQ KEX warning; PQ-only profile "in preparation" |
| Debian 12 (bookworm) | 3.0.2x | 9.2p1 (10.0p1 in bookworm-backports) | 3.7.9 | SSH sntrup761; TLS **no** native PQC (oqsprovider source build possible) |
| Debian 13 (trixie) | 3.5.9–3.5.10 | 10.0p1 | 3.8.9 (no backend) | TLS+SSH default-on |
| Debian 14 (forky) | 3.6.5 | 10.6p2 | 3.8.14 (no backend) | default-on + warning; `ssh-mldsa44-ed25519` default |

## Per-release behavior

- **Default-on tracks (25.10, 26.04, trixie, forky):** OpenSSL >=3.5
  already prefers `X25519MLKEM768` and sends both X25519MLKEM768 and
  X25519 shares. The role *verifies and audits*; it changes no package
  and no `openssl.cnf` content when everything is already correct.
- **Debian 12 bookworm:** `openssh 1:10.0p1-7~bpo12+1` from
  bookworm-backports gives mlkem768x25519 default KEX **without a
  dist-upgrade**. The role enables the repo, upgrades only
  `openssh-client`/`openssh-server`, installs an apt *preferences* pin
  (Pin-Priority 990 — never `apt-mark hold`, which would block security
  updates), runs `sshd -t`, and reports the connectivity path.
- **Ubuntu 24.04 noble / bookworm TLS:** OpenSSL <3.5 → the only TLS-PQC
  path is a source build of **liboqs 0.16.0 + oqsprovider 0.12.0**
  (`pqc_debian_build_oqsprovider: true`, guarded by `creates:` +
  provider-listing validation; on validation failure the openssl.cnf
  edit is rolled back). With the flag off the role ends `partial`,
  records a `contained` finding, and documents the sidecar path.

## unattended-upgrades origins stanza

If the pinned backports openssh is to keep receiving security updates,
`/etc/apt/apt.conf.d/50unattended-upgrades` origins must include:

```
Unattended-Upgrade::Origins-Pattern {
        "origin=Debian,archive=${distro_codename}-backports,label=Debian";
};
```

## Curve-pin audit

Pinned classical curve lists silently kill PQC (digest §7.1):
`ssl_ecdh_curve`, `SSLOpenSSLConfCmd Curves`, `set_ecdh_curve()`,
`tls_eecdh_auto_curves`, copied `KexAlgorithms` hardening lines. The
audit always runs (read-only); mutation is opt-in via
`pqc_debian_fix_tls_pins`. Keep `X25519` in every group list — the
1,216-byte ClientHello share fragments on bad middleboxes.

## WarnWeakCrypto / composite signatures

OpenSSH >=10.1 (Ubuntu 26.04, Debian 14) warns on non-PQ KEX via
`WarnWeakCrypto`. OpenSSH 10.6 (forky) defaults to
`ssh-mldsa44-ed25519` composite host signatures — the sole permitted
Ed25519 use; `ecdsa-sha2-nistp384` host keys remain the classical
signature fallback. Standalone Ed25519 keys are flagged for rotation,
never silently deleted.

## GnuTLS containment report format

There is **no usable GnuTLS PQC on this family** (no leancrypto, no
liboqs/oqsprovider in archive — leancrypto ITP #1109762). The role
emits per-service findings:

```yaml
surface: tls-gnutls
classification: contained
service: <daemon>
reason: "GnuTLS <ver> has no usable PQC on Debian/Ubuntu"
recommended_action: "monitor ITP #1109762; classical floor applies"
```

## oqsprovider build/rollback (OpenSSL <3.5 tracks)

```sh
# build (the role's automated equivalent):
cmake -S liboqs -B build -GNinja -DCMAKE_INSTALL_PREFIX=/usr/local && ninja -C build && ninja -C build install
cmake -S oqs-provider -B build -GNinja -DCMAKE_PREFIX_PATH=/usr/local && ninja -C build && ninja -C build install
# activate in /etc/ssl/openssl.cnf [provider_sect]:
#   oqsprovider = oqsprovider_sect / [oqsprovider_sect] activate = 1
# rollback: remove the stanza, restore openssl.cnf backup
```

## Verification

```sh
openssl list -providers | grep oqsprovider
openssl list -kem-algorithms | grep -i mlkem
openssl s_client -connect host:443 -groups X25519MLKEM768 -tls1_3 -brief
ssh -Q kex | grep -E 'mlkem|sntrup761'
sshd -T | grep -i kexalgorithms          # effective order
ssh -G host | grep -i kexalgorithms
dpkg-query -W -f='${Version}' openssh-server   # bookworm: 1:10.0p1-7~bpo12+1
apt-get --simulate upgrade | grep openssh      # pin survives upgrades
```

## Rollback

Restore the timestamped tarball under `pqc_backup_dir`, remove the apt
pin + backports source, reinstall the distro openssh version, and
remove the oqsprovider `provider_sect` stanza — the `Rollback debian
platform` handler prints the exact steps.
