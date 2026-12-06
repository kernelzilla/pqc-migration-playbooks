# fluxcapacitor.pqc — `platform_netbsd` role

NetBSD 10.x/11.x platform crypto layer. No crypto-policies — policy is
`/etc/openssl/openssl.cnf`, `sshd_config`, rc.conf, and per-daemon
config. This role is that layer.

## Per-release behavior

| `pqc_netbsd_track` | Action |
|---|---|
| `11` (>=11.0) | verify/enforce — base OpenSSL 3.5.7+ + OpenSSH 10.3/10.6 default-on; optional `Groups` pin (`pqc_netbsd_pin_tls_groups`) |
| `10` (10.x) | OpenSSL 3.0.21 → pkgsrc `oqs-provider` 0.10.0 activated in `/etc/openssl/openssl.cnf`; base OpenSSH 9.6 = sntrup761 floor unless `pqc_netbsd_pkgsrc_sshd` picks pkgsrc openssh 10.5p1 (`/usr/pkg`) |
| unsupported | <10 skip/fail |

## Mixed pkgsrc linkage (the key gotcha)

Builtin-linked daemons read `/etc/openssl/openssl.cnf`; pkgsrc-linked
read `/usr/pkg/etc/openssl/openssl.cnf`. The role detects per-daemon
linkage with `ldd` (never assumes) and lands the oqsprovider stanza in
every cnf a TLS-exposed daemon reads. `PREFER_PKGSRC=openssl` + full
rebuild is a heavier opt-in (`pqc_netbsd_prefer_pkgsrc_ssl`).

## racoon — never configured

Base `racoon` is an abandoned IKEv1 daemon (upstream dead 2014) — the
role emits a `contained` finding recommending disable + strongSwan
>=6.0.2 source build (`pqc_netbsd_strongswan_source`; pkgsrc-wip 5.7.1
is too old). rosenpass is unpackaged → source build or out-of-band
PSK rotation.

## Key variables

`pqc_netbsd_install_oqsprovider`/`_activate_oqsprovider`,
`pqc_netbsd_pkgsrc_sshd`, `pqc_netbsd_prefer_pkgsrc_ssl`,
`pqc_netbsd_pin_tls_groups`/`_tls_groups`,
`pqc_netbsd_strongswan_source`/`_version`, `pqc_netbsd_rosenpass_source`,
`pqc_netbsd_restart_services`, `pqc_netbsd_oqs_module`.

## Rollback

`rollback.yml` removes the provider stanzas (base + pkgsrc cnf), the
Groups pin, `rc.conf.d/pkgsrc_sshd`, and the swanctl drop-in; `.bak`
files cover file edits; `pkgin remove` is manual.

## License

Apache-2.0
