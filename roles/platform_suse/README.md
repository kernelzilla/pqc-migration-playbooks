# fluxcapacitor.pqc — `platform_suse` role

SUSE-family crypto-policies layer: SLES 15 SP6/SP7, SLES 16.x,
openSUSE Leap 15.6/16.0, Tumbleweed. Mirrors `platform_rhel` structure
with SUSE-specific version facts and zypper modules. Transactional
variants (MicroOS, Leap Micro, Aeon/Kalpa) are detected by mechanism
and **skipped with documentation, never written to**.

## Per-track behavior

| `pqc_suse_track` | Action |
|---|---|
| `15sp6` | verify sntrup761 default; `partial` + contain (OpenSSL 3.1.4) |
| `15sp7` | precondition OpenSSL >=3.5.0; opt-in `pqc_suse_apply_maintenance_patches` applies **only** the `SUSE-RU-2026:4110-1` minimal set (openssl-3, crypto-policies, openssh); then vendor PQC policy |
| `16.0`, `16.1+`, `leap-16.0`, `tumbleweed` | assert-only — zero mutations |
| `leap-15.6` | opt-in OBS `security:tls` (`pqc_suse_leap_obs_tls_repo`) → openssl-3 3.5.3; else `partial` |

## Key variables

`pqc_suse_policy` (per-track map), `pqc_suse_subpolicies`,
`pqc_suse_restart_services` (default `[]`), `pqc_suse_apply_maintenance_patches`,
`pqc_suse_leap_obs_tls_repo`, `pqc_suse_strongswan` (OBS `network:vpn`
on SLES/Leap; main OSS on Tumbleweed — **libreswan is dropped on
SUSE**), `pqc_suse_pqc_zypper_plugin`, `pqc_suse_sp7_advisory`.

## Rollback

```sh
update-crypto-policies --set '<previous>'
tar -C / -xzf /var/backups/pqc/crypto-policies-<epoch>.tgz
zypper rr security-tls network-vpn          # OBS repos if added
zypper in --oldpackage <pkg>                # downgrade patched pkgs
```

or notify `Rollback suse platform`. See `docs/platform-suse.md`.

## License

Apache-2.0
