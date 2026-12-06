# fluxcapacitor.pqc — `platform_debian` role

Debian/Ubuntu platform crypto layer. **There is no crypto-policies
framework on this family** — the levers are `openssl.cnf` provider
config, package versions (incl. backports), and per-daemon settings.

## Per-release behavior

| `pqc_debian_track` | Action |
|---|---|
| `ubuntu-24.04` (noble) | SSH sntrup761 already default; TLS PQC only via opt-in `pqc_debian_build_oqsprovider` source build; else `partial` + contain |
| `ubuntu-25.10`, `ubuntu-26.04` | default-on — verify + audit pins only |
| `debian-12` (bookworm) | `bookworm-backports` openssh 1:10.0p1 (`pqc_debian_bookworm_backports`) + apt pin; TLS via opt-in oqsprovider build |
| `debian-13` (trixie) | default-on — verify only |
| `debian-14` (forky) | default-on + `ssh-mldsa44-ed25519` composite note |

## Key variables

`pqc_debian_build_oqsprovider`, `pqc_debian_bookworm_backports`,
`pqc_debian_fix_tls_pins` (opt-in mutation of classical curve pins —
the audit itself always runs), `pqc_debian_restart_services` (default
`[]`), `pqc_backup_dir`, `pqc_debian_oqsprovider_version`/`_liboqs_version`/`_oqs_prefix`.

## GnuTLS honesty

GnuTLS has no usable PQC on Debian/Ubuntu (no leancrypto/liboqs in
archive — ITP #1109762). The role enumerates GnuTLS-linked services
into `pqc_gnutls_services` and emits `contained` findings; it never
reports GnuTLS PQC as configured.

## Rollback

Every file mutation has `backup: true`; `/etc/ssl/openssl.cnf` and
`/etc/ssh` are also tarballed under `pqc_backup_dir`. Undo steps:

```sh
rm /etc/apt/preferences.d/pqc-openssh-backports /etc/apt/sources.list.d/pqc-backports.list
tar -C / -xzf /var/backups/pqc/debian-crypto-<epoch>.tgz
apt-get install openssh-server=<distro version>   # downgrade is manual
```

or trigger the `Rollback debian platform` handler for guidance. See
`docs/platform-debian-family.md` for the full matrix, oqsprovider
build/rollback steps, and unattended-upgrades origins stanza.

## License

Apache-2.0
