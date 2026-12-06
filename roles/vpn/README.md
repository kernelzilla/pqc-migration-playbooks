# fluxcapacitor.pqc — `vpn` role

IKEv2 post-quantum key exchange (**RFC 9370** multiple KE over RFC 9242
transport; **RFC 8784** PPK interim) for strongSwan and libreswan;
WireGuard hardened with Rosenpass rotating PresharedKeys; OpenVPN
hybrid `tls-groups`; NetBSD `racoon` containment.

## Why `ke1_`/`addke1=` slots exist

IKE_SA_INIT **cannot be fragmented before authentication**, and an
ML-KEM public key (768: ~1.2 KB; 1024: ~1.5 KB) will not fit. RFC 9370
solves this by completing a small classical first KE in IKE_SA_INIT and
carrying ML-KEM in an `IKE_INTERMEDIATE` exchange afterwards —
hence `ke1_mlkem768` (strongSwan) and `addke1=ml_kem_768` (libreswan).

## Requirements

| Daemon | Floor | Backend |
|---|---|---|
| strongSwan | >=6.0.0 | `ml` plugin / Botan >=3.6 / wolfSSL >=5.7.4 / AWS-LC >=1.37 / OpenSSL 3.5 (>=6.0.2) |
| libreswan | >=5.4 | NSS >=3.118.1 |
| Rosenpass | 0.2.x | rp + wg UDP ports |
| OpenVPN | linked OpenSSL >=3.5 | `ldd $(command -v openvpn)` |

Role variables (all `pqc_vpn_*`; see `defaults/main.yml`):
`pqc_vpn_strongswan_proposal` (default
`aes256gcm16-prfsha384-x25519-ke1_mlkem768`),
`pqc_vpn_libreswan_ike`, `pqc_vpn_ppk_fallback`, `pqc_vpn_rosenpass`,
`pqc_vpn_validate_parallel`, `pqc_vpn_build_from_source`,
`pqc_vpn_openvpn_tls_groups`, `pqc_vpn_manage_firewall`.

Pure/cnsa2 proposals (`ke1_mlkem1024`, libreswan `kem=`) require
`pqc_pure_ack: true`.

## Rollback

- Remove `/etc/swanctl/conf.d/pqc.conf` (or the managed blockinfile
  block in swanctl.conf) and `/etc/ipsec.d/pqc.conf`, restore `.bak`
  backups, `swanctl --load-all` / `ipsec restart`.
- `ansible-playbook playbooks/vpn.yml -e pqc_vpn_rollback=true` or the
  `Rollback vpn` handler removes managed drop-ins and reloads daemons.
- WireGuard PSKs revert to static config; rosenpass unit removal is
  handled by the same rollback path.

See `docs/vpn-pqc.md` for the per-daemon version matrix, packaging
gaps, MTU warnings, and step-by-step rollback.

## License

Apache-2.0
