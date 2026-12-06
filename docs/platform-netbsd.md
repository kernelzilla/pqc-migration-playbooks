# NetBSD platform layer — operator guide

NetBSD has no distro crypto-policies framework — policy is expressed
through `/etc/openssl/openssl.cnf` (base), `/usr/pkg/etc/openssl/openssl.cnf`
(pkgsrc), `sshd_config`, `rc.conf`/`rc.d`, and per-daemon config. This
role is that layer for NetBSD 10.x/11.x.

## Support matrix

| Release | Base OpenSSL | Base OpenSSH | PQC path |
|---|---|---|---|
| 11.x (11.0 Aug 2026, 11.1 Nov 2026) | **3.5.7+** | **10.3/10.6** (mlkem default; 10.6 `ssh-mldsa44-ed25519` composite default) | **default-on** — verify/enforce + optional `Groups` pin |
| 10.x (10.2 Sep 2026) | 3.0.21 | 9.6 | TLS via pkgsrc `oqs-provider` 0.10.0; SSH sntrup761 floor or pkgsrc openssh 10.5p1 |
| <10 | — | — | unsupported (skip unless `pqc_strict`) |

## Per-release behavior

- **11.x**: assert `openssl list -tls-groups -tls1_3` shows
  `X25519MLKEM768`, `openssl list -kem-algorithms` shows ML-KEM,
  `ssh -Q kex`/`sshd -T` show `mlkem768x25519-sha256`. Optional
  `Groups =` pin via `pqc_netbsd_pin_tls_groups` (NetBSD's cnf is
  `/etc/openssl/openssl.cnf`, **not** `/etc/ssl/`).
- **10.x TLS**: `pkgin install oqs-provider` (0.10.0; module at
  `/usr/pkg/lib/ossl-modules/oqsprovider.so`), then a `provider_sect`
  stanza keeping `default` active alongside it.
- **10.x SSH decision**: base OpenSSH 9.6 tops out at
  `sntrup761x25519-sha512` (PQ but not NIST-standardized → `hybrid`
  floor). pkgsrc `security/openssh` 10.5p1 installs under `/usr/pkg`
  alongside base — the operator chooses via `pqc_netbsd_pkgsrc_sshd`
  (rc.conf.d wiring is rendered; base sshd is never stopped
  automatically).

## Mixed pkgsrc linkage — never assume

Linkage is **mixed, not uniform**: binaries built against base
("builtin") OpenSSL read `/etc/openssl/openssl.cnf`; binaries linked
to pkgsrc's `security/openssl` read
`/usr/pkg/etc/openssl/openssl.cnf` (the package's PKG_SYSCONFDIR).
The role probes each TLS-exposed daemon with `ldd <bin> | grep libssl`
and lands the provider stanza in **every** openssl.cnf a daemon
actually reads. `PREFER_PKGSRC=openssl` in `mk.conf` + a full pkgsrc
rebuild is the heavier opt-in (`pqc_netbsd_prefer_pkgsrc_ssl`, default
false — full rebuild blast radius).

## IPsec — racoon is never configured

Base `racoon` is an **abandoned IKEv1 daemon** (upstream dead since
2014, known issues): if detected, the role emits a `contained`
finding recommending `racoon=YES` removal and replacement. There is
**no packaged IKEv2 with RFC 9370** — pkgsrc-wip strongSwan is only
5.7.1. Options: `pqc_netbsd_strongswan_source: true` (idempotent
source build of strongSwan >=6.0.2) or the default `contained`
classification + documented gap. rosenpass is unpackaged — source
build or the out-of-band WireGuard PSK rotation procedure
(`docs/vpn-pqc.md`).

## System-management notes

Enablement is `rc.conf`/`rc.d` (the role manages
`/etc/rc.conf.d/` drop-ins; `sysrc` where present); binary packages
via `pkgin`; base updates via `sysupgrade`/`sysinst` are out of scope —
version floors are reported only. Another gotcha: adding PQ group
names on OpenSSL <3.5/non-provider setups passes configtest but fails
at service start — the role validates the **linked** library and
provider list, not `openssl version`.

## Verification commands

```sh
sysctl kern.osrelease
/usr/bin/openssl version -a                       # base
/usr/pkg/bin/openssl version -a                   # pkgsrc (if installed)
openssl list -tls-groups -tls1_3 | grep -i mlkem  # 11.x
openssl list -providers                           # 10.x: oqsprovider
openssl list -kem-algorithms -provider oqsprovider
openssl s_client -connect host:443 -groups X25519MLKEM768 -tls1_3 -brief
ssh -Q kex | grep -E 'mlkem|sntrup761'
sshd -T | grep -i kexalgorithms
pkg_info | grep -E 'oqs-provider|openssh|strongswan'
ldd /usr/pkg/sbin/nginx | grep libssl             # per-daemon linkage
```

## Rollback

Remove marker blocks in both openssl.cnf files, the `Groups` pin,
`/etc/rc.conf.d/pkgsrc_sshd`, and
`/usr/pkg/etc/swanctl/conf.d/pqc.conf`; restore `.bak` files;
`pkgin remove` installed packages as desired. Base sshd was never
stopped — the pkgsrc sshd path is additive.

## Testing

**Docker cannot run NetBSD.** Same constraint as FreeBSD: the molecule
scenario is a `delegated`-driver skeleton; real coverage is a
Vagrant/manual-VM matrix (e.g. `NetBSD/NetBSD-11.0` libvirt box or a
VM built from ISO). Set `ansible_python_interpreter` to the
pkgsrc-installed Python (`/usr/pkg/bin/python*`).
