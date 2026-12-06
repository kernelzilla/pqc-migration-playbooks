# FreeBSD platform layer — operator guide

FreeBSD has no crypto-policies framework; the policy levers are base
system versions, `/etc/ssl/openssl.cnf`, `sshd_config`, ports
providers, and per-daemon config. This role is that layer for
FreeBSD 14.x/15.x.

## Support matrix

| Release | Base OpenSSL | Base OpenSSH | PQC path |
|---|---|---|---|
| 15.x (15.0 Dec 2025, 15.1 Jun 2026) | **3.5.x** (ML-KEM/ML-DSA/SLH-DSA) | **10.0p2** (mlkem768x25519 default) | **default-on** — verify + enforce + remove stale pins |
| 14.4 (Mar 2026)+ | 3.0.20 — upstream EOL **Sep 7, 2026** | 10.0p2 (mlkem default) | SSH default-on; TLS via `security/openssl-oqsprovider` 0.12.0 (liboqs 0.16.0) |
| 14.3 | 3.0.16 | 9.9p2 (mlkem supported, sntrup761 preferred) | pin mlkem first; TLS via oqsprovider |
| ≤14.2 | 3.0.x | ≤9.8 | sntrup761 floor; TLS classical-only unless oqsprovider |

Pkg-installed daemons (nginx/apache/lighttpd/haproxy) link **base
OpenSSL** — on 15.x they inherit PQC TLS groups for free.

## Per-release details

- **15.x**: job is *verify + enforce + remove stale pins*, not
  enablement. Asserts `openssl list -tls-groups -tls1_3` contains
  `X25519MLKEM768`, `openssl list -kem-algorithms` lists ML-KEM, and
  `sshd -T` shows `mlkem768x25519-sha256` first.
- **14.x TLS path**: `pkg install openssl-oqsprovider`, then activate
  it in `/etc/ssl/openssl.cnf` `[provider_sect]` **with the
  `module = /usr/local/lib/ossl-modules/oqsprovider.so` directive** —
  the .so lives under the ports prefix, outside base OpenSSL's module
  search dir (the pkg ships an `oqsprovider.cnf` stanza which may be
  merged instead). Post-check: `openssl list -providers` and
  `openssl list -kem-algorithms -provider oqsprovider` — **do not use
  `openssl list -tls-groups` on 14.x** (3.0 lacks it). The role sets
  `pqc_freebsd_openssl30_eol: true` and recommends migrating to 15.x.
- **14.x daemon group lists**: must use oqsprovider names
  (`x25519_mlkem768`, `p256_mlkem768` — enumerate at runtime via
  `openssl list -kem-algorithms -provider oqsprovider`; never
  hardcode). Keep `X25519`/`prime256v1` fallback last.
- **14.3 SSH**: OpenSSH 9.9p2 prefers sntrup761; the role drops
  `00-pqc-kex.conf` pinning mlkem first **and adds the `Include` line
  stock `sshd_config` lacks** (drop-ins are inert without it).
- **≤14.2**: sntrup761x25519-sha512 pinned — PQ but not NIST-
  standardized; SSH classified `hybrid`, TLS `classical-only`.

## Ports `ssl=openssl35` heavy opt-in

`DEFAULT_VERSIONS += ssl=openssl35` in `/etc/make.conf` forces ports
to link the OpenSSL 3.5 port — **requires a full poudriere/pkg
rebuild of all OpenSSL-linked ports**. Opt-in only
(`pqc_freebsd_ports_ssl35`), with an explicit warning.

## Pkgbase (15.x)

When `pkg which /usr/bin/openssl` resolves to `FreeBSD-openssl*`, base
is managed as packages: updates go through `pkg upgrade` of the
`FreeBSD-*` set, not `freebsd-update`; opt-in `pkg lock`/`pkg unlock`
via `pqc_freebsd_pkgbase_lock`. Non-pkgbase hosts use
`freebsd-update fetch/install`. The role never runs upgrades
implicitly (`pqc_freebsd_run_pkg_upgrade`).

## VPN

`security/strongswan` 6.1.0 is the only supported IKEv2 path (no IKE
daemon in base) — `pqc_freebsd_strongswan` installs it and renders an
RFC 9370 conn (`x25519-ke1_mlkem768`, pure `ke1_mlkem1024` under
`pure_pqc`). `net/rosenpass` 0.2.3 feeds WireGuard rotating
PresharedKeys (`pqc_freebsd_rosenpass`): needs the `if_wg` kernel
module + two UDP ports.

## Verification commands

```sh
freebsd-version -ku
openssl version -a
openssl list -tls-groups -tls1_3 | grep -i mlkem        # 15.x
openssl list -providers                                 # 14.x: oqsprovider
openssl list -kem-algorithms -provider oqsprovider      # 14.x
openssl s_client -connect host:443 -groups X25519MLKEM768 -tls1_3 -brief
ssh -Q kex | grep -E 'mlkem|sntrup761'
sshd -T -C user=root,host=x,addr=1.2.3.4 | grep -i kexalgorithms
pkg query '%n-%v' openssl-oqsprovider strongswan rosenpass
swanctl --list-sas                                      # IKE SA KE1_ML_KEM
wg show wg0 preshared-keys
```

## Rollback

Remove `/etc/ssh/sshd_config.d/00-pqc-kex.conf`, the
`{mark} fluxcapacitor.pqc oqsprovider` block in `/etc/ssl/openssl.cnf`,
`/usr/local/etc/swanctl/conf.d/pqc.conf`, and
`/usr/local/etc/rc.d/rosenpass`; restore `.bak` files; `pkg delete`
installed packages if desired. `Rollback freebsd platform` handler
runs `roles/platform_freebsd/tasks/rollback.yml`.

## At-rest encryption note

GELI/ZFS are symmetric-only (AES-256 ≈128-bit post-Grover) — no PQ
migration needed.
