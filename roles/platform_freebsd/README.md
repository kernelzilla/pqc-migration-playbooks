# fluxcapacitor.pqc — `platform_freebsd` role

FreeBSD 14.x/15.x platform crypto layer. Base OpenSSL/OpenSSH versions
decide everything; there is no crypto-policies framework — policy is
expressed via `/etc/ssl/openssl.cnf`, `sshd_config`, and per-daemon
config.

## Per-release behavior

| `pqc_freebsd_track` | Action |
|---|---|
| `15` (>=15.0) | verify/enforce — base OpenSSL 3.5.x + OpenSSH 10.0p2 already default-on; audit + (default) remove stale KEX pins |
| `14.4+` | OpenSSH 10.0p2 default; TLS via ports `openssl-oqsprovider` (0.12.0→liboqs 0.16.0) activated in `/etc/ssl/openssl.cnf` provider_sect (`module =` directive required) |
| `14.3` | OpenSSH 9.9p2 — pin mlkem first (keeps sntrup761+curve25519 fallbacks); needs `Include sshd_config.d` since stock ships none; OpenSSL 3.0.16 + oqsprovider path |
| `<=14.2` | sntrup761 legacy floor; TLS classical-only unless oqsprovider path applies |

## Key variables

`pqc_freebsd_remove_stale_pins` (default true on 15.x),
`pqc_freebsd_fix_tls_pins`, `pqc_freebsd_restart_services` (default
`[]` audit-only), `pqc_freebsd_install_oqsprovider`/`_activate_oqsprovider`,
`pqc_freebsd_ports_ssl35` (heavy opt-in — full poudriere rebuild),
`pqc_freebsd_strongswan`, `pqc_freebsd_rosenpass`,
`pqc_freebsd_run_pkg_upgrade`, `pqc_freebsd_pkgbase_lock`.

## Rollback

`rollback.yml` / `Rollback freebsd platform` removes the managed sshd
drop-in, the openssl.cnf marker block, swanctl drop-in, and the
rosenpass rc script; `.bak` files cover every file mutation. `pkg
delete` for installed packages is a manual choice.

See `docs/platform-freebsd.md` + `docs/testing-freebsd.md` (Docker
cannot run FreeBSD — Vagrant/VM strategy documented).

## License

Apache-2.0
