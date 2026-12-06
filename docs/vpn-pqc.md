# VPN / IPsec post-quantum migration — operator guide

Governing standards: **RFC 9370** (IKEv2 multiple key exchanges over
RFC 9242 transport, `IKE_INTERMEDIATE` + `IKE_FOLLOWUP_KE`),
**RFC 8784** (PPK mixing, interim), `draft-ietf-ipsecme-ikev2-mlkem`
(KE IDs 35/36/37, RFC Editor queue).

## Why ML-KEM cannot go in IKE_SA_INIT

IKE_SA_INIT **cannot be fragmented before authentication** — the peers
have not yet established trust, so large messages would be dropped or
amplification-abusable. An ML-KEM-768 public key (~1.2 KB) and an
ML-KEM-1024 ciphertext (~1.5 KB) do not fit safely. RFC 9370 therefore
runs a **small classical first KE** (x25519 / dh19–21) inside
IKE_SA_INIT, then carries ML-KEM in an `IKE_INTERMEDIATE` exchange.
That is why configs use `ke1_` (strongSwan) / `addke1=` (libreswan)
slots — never the primary KE slot.

## Daemon version matrix

| Daemon | PQ floor | Config syntax | Notes |
|---|---|---|---|
| strongSwan | >=6.0.0 (>=6.0.2 for OpenSSL-3.5 backend) | `proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768` | `ke2_` = 2nd round; `ke1_none` = optional round |
| libreswan | >=5.4 + NSS >=3.118.1 | `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` + `intermediate=yes`; pure `kem=ml_kem_768` | PPK `ppk=insist` since 3.28 (interim) |
| WireGuard | protocol fixed-classical | Rosenpass rotating `PresharedKey` | 2 UDP ports (rp + wg) |
| OpenVPN | linked OpenSSL >=3.5 | `tls-groups X25519MLKEM768:X25519` | check `ldd`, not `openssl version` |
| racoon (NetBSD) | none — abandoned IKEv1 | **never configured** | containment/replacement only |

`intermediate=yes` is implicit when only `addkeN=` slots appear, but
required when classical and hybrid proposal sets are mixed in one
`ike=` list.

## Per-OS packaging gaps

| OS | strongSwan | libreswan | rosenpass |
|---|---|---|---|
| RHEL | EPEL only (unsupported) | 5.4 in RHEL 10.3 | — |
| SLES/Leap | OBS `network:vpn` 6.0.4 | **dropped — unavailable** | — |
| Tumbleweed | main OSS repo | — | — |
| Debian/Ubuntu | archive (check >=6.0.0) | archive (check >=5.4) | **not in main** — static binaries |
| FreeBSD | ports `security/strongswan` 6.1.0 | — | ports `net/rosenpass` 0.2.3 |
| NetBSD | pkgsrc-wip 5.7.1 **too old** → source build | source build | unpackaged → source build |

## RFC 8784 PPK — interim status

`ppk=insist` (libreswan >=3.28) mixes a post-quantum preshared key into
IKE SA keying material. It is **not** standardized PQ key exchange —
deploy as a stopgap where RFC 9370 is unavailable, and plan the
RFC 9370 upgrade.

## WireGuard + Rosenpass

`rp` performs a PQ handshake (McEliece+Kyber hybrid) and injects a
rotating `PresharedKey` into the WireGuard peer every couple of
minutes. Requires **two UDP ports**: rosenpass's own (default 9999)
and the wg port (51820). Where Rosenpass cannot run (NetBSD, no
packages), use the out-of-band procedure: derive a PSK over a PQ-safe
channel, distribute via vault, rotate with `wg set <iface> peer <pub>
preshared-key` on a schedule.

## MTU / fragmentation warnings

- ML-KEM-1024 additional-KE payloads ≈1.5 KB. Ensure IKE
  fragmentation (RFC 7383) is functional and path MTU tolerates it;
  prefer ML-KEM-768 hybrids unless CNSA 2.0 alignment is required.
- TLS-side note: keep `X25519` in group lists (ClientHello ~1,216 B
  share fragmentation tolerance).

## NetBSD racoon

Base `racoon` is abandoned IKEv1 (upstream dead since 2014, known
issues). The role **never** configures it. Detection produces a
`contained` finding: disable `racoon=YES` in `/etc/rc.conf` and
replace with strongSwan >=6.0.2 built from source (pkgsrc-wip 5.7.1 is
too old) or libreswan >=5.4.

## Rollback per daemon

| Daemon | Rollback |
|---|---|
| strongSwan | remove `swanctl/conf.d/pqc.conf` or the managed block; `swanctl --load-all`; restore `.bak` |
| libreswan | remove `/etc/ipsec.d/pqc.conf`; `ipsec restart`; restore `.bak` |
| WireGuard | remove rosenpass unit; peer `PresharedKey` lines revert to static config |
| OpenVPN | remove `tls-groups` line; restart openvpn |

## Verification

```sh
swanctl --list-sas          # expect KE1_ML_KEM_768 in proposals
ipsec whack --status        # expect addke/ML_KEM evidence
wg show wg0 preshared-keys  # non-empty PSK per peer
scripts/verify-vpn.sh --iface wg0 --openvpn host:port
```
