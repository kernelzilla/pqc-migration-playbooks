# fluxcapacitor.pqc — `platform_rhel` role

RHEL/EL-family (RHEL 9.x/10.x, AlmaLinux, Rocky, CentOS Stream, Oracle
Linux) platform crypto layer via the `crypto-policies` framework.

## Behavior per release track

| `pqc_rhel_release_track` | Action | Notes |
|---|---|---|
| `9.0-9.6` | CONTAIN — SSH sntrup761 subpolicy only | `pqc_status: partial`; TLS stays classical, upgrade path documented |
| `9.7`, `9.8` | `update-crypto-policies --set DEFAULT:PQ` | 9.8 verifies mlkem768x25519 ssh KEX (RHBA-2026:18629) |
| `10.0` | install `crypto-policies-pq-preview`, set `DEFAULT:TEST-PQ` | tech-preview warning |
| `10.1-10.2`, `10.3+` | assert-only by default — zero mutations | explicit `NO-PQ`/`TEST-PQ` overrides honored under their opt-ins |

Pure `TEST-PQ` (pure_pqc/`pqc_profile: pure|cnsa2`) additionally needs
`pqc_pure_ack: true` and is refused on 9.x/10.0 and under FIPS (pure-PQ
primitives are not FIPS-140-3 validated — `SecP256r1MLKEM768` hybrid
works in FIPS on 10.1+).

## Key variables

`pqc_rhel_policy` (per-track map), `pqc_rhel_subpolicies`,
`pqc_rhel_restart_services` (default `[]` = report-only; sshd restarts
are always `sshd -t`-gated), `pqc_rhel_allow_disable`,
`pqc_rhel_ipsec_backend`, `pqc_rhel_epel_strongswan`,
`pqc_rhel_install_liboqs`, `pqc_rhel_pkgsign_preview`,
`pqc_backup_dir` (`/var/backups/pqc`).

## Outputs (verify-role contract)

`pqc_status`, `pqc_platform_facts` (per-surface `classification`,
`negotiated_check_cmd`, `floor_met`), `pqc_surfaces[]`,
`pqc_verify_results.policy`, `pqc_policy_findings`.

## Rollback

Every `--set`/`.mod` change is preceded by a timestamped
`/etc/crypto-policies` tarball under `pqc_backup_dir` and a captured
`update-crypto-policies --show`. Roll back with:

```sh
update-crypto-policies --set '<previous policy>'
tar -C / -xzf /var/backups/pqc/crypto-policies-<epoch>.tgz
```

or trigger the `Rollback platform policy` handler. See
`docs/platform-rhel.md` for the full decision table and manual checks.

## License

Apache-2.0
