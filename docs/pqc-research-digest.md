# PQC research digest — verified December 2026

Authoritative baseline for all content generated in this repo. Compiled from
web research against primary sources; treat claims here as the fact baseline
unless a newer primary source supersedes them. Key sources are listed inline.

## 1. Standards & policy baseline

| Item | Status (Dec 2026) |
|---|---|
| FIPS 203 ML-KEM | Final (Aug 13, 2024). Param sets 512/768/1024. NIST planning note Nov 17, 2025 flagged a future revision (errata spreadsheet). |
| FIPS 204 ML-DSA | Final (Aug 13, 2024). Param sets 44/65/87. Minor errata notes Feb + Jul 2026. |
| FIPS 205 SLH-DSA | Final (Aug 13, 2024). 12 param sets; conservative hash-based sig. |
| FIPS 206 FN-DSA (Falcon) | In development; no public draft as of Dec 2026 (stalled in approvals). |
| FIPS 207 HQC | Selected Mar 11, 2025 (backup code-based KEM); IPD imminent, not published. ML-KEM remains the recommended default KEM. |
| SP 800-208 (LMS/XMSS) | Final since 2020; CNSA 2.0 firmware signing. |
| SP 800-227 (KEM recommendations) | Final Sept 18, 2025. §4.6: PQ/T hybrids allowed, not required; approved combiners specified. |
| SP 800-230 (extra SLH-DSA params) | IPD Apr 13, 2026; ≤2^24 sigs/key, NOT for general use. |
| RFC 10024 | Final Aug 10, 2026 — hybrid TLS 1.3 groups: `X25519MLKEM768` (recommended; codepoint 0x11EC), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. |
| Pure-ML-KEM TLS groups (draft-ietf-tls-mlkem) | IESG-approved Sept 2026; in RFC Editor queue (held briefly on appeals); will publish Informational with "N" IANA marking. Groups MLKEM512/768/1024 already usable in OpenSSL 3.5. |
| ML-DSA in X.509 | RFC 9881 (Oct 2025). SLH-DSA in X.509: RFC 9909 (Dec 2025). |
| Composite/hybrid certs (draft-ietf-lamps-pq-composite-sigs-19) | IESG-approved Apr 22, 2026; in RFC Editor queue — NOT an RFC yet; OIDs/encodings may still shift. |
| IKEv2 multiple key exchanges | RFC 9370 (IKE_INTERMEDIATE via RFC 9242 transport, IKE_FOLLOWUP_KE). RFC 8784 = PPK mixing (simpler interim). draft-ietf-ipsecme-ikev2-mlkem in RFC Editor queue (KE IDs 35/36/37). |
| OpenSSH composite sig | `ssh-mldsa44-ed25519` per draft-miller-sshm-composite-sigs; enabled by default in OpenSSH 10.6 (additive — classical signature fallback is ECDSA-P384; standalone Ed25519 deprecated per §7.8). Pure `ssh-mldsa-44/65/87` draft under SSHM WG adoption. |

## 2. NSA / CNSA 2.0 (current)

CNSA 2.0 FAQ v2.2 (Oct 2026, U/OO/6072712-26) is the current authoritative doc.
Required algorithms: **AES-256; ML-KEM-1024 only; ML-DSA-87 only; SHA-384/512;
LMS/XMSS (SP 800-208) for firmware signing (LMS SHA-256/192 recommended).**
SLH-DSA is explicitly NOT part of CNSA 2.0. NSA does not require hybrids for
security; hybrids tolerated where protocol/interop demands (TLS per RFC 10024;
IKEv2 profile keeps CNSA 1.0 KE fortified by ML-KEM-1024). End state is pure
ML-KEM-1024 / ML-DSA-87.

Binding CNSSP 15 dates (policy, reaffirmed in FAQ v2.2):
- Jan 1, 2027 — CNSA 2.0 required in all new products/services (procurement gate)
- Dec 31, 2030 — equipment that can't support CNSA 2.0 must be phased out
- Dec 31, 2031 — CNSA 2.0 mandated for all protocol use

Older 2022 per-category timetable (browsers/cloud exclusive 2033, OS 2027→2033,
etc.) is NOT in the current FAQ — treat as notional context only.

**NEW Dec 2, 2026**: NSA press release + CSA "Immediate Actions to Push Toward
Post-Quantum" (PP-26-4956). Trigger: "Frontier SI companies" disclosed recent
discoveries impacting security of some crypto in use (Anthropic Mythos: HAWK
break, round-reduced AES attack — assessed NOT an immediate widespread threat).
Deadlines unchanged. Six ordered actions:
1. Inventory all crypto (TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity);
   flag long-lived/mission-critical/internet-facing first.
2. Move TLS to 1.3 with approved PQC or hybrid profiles per RFC 10024; remove
   weaker EC curves and deprecated DH groups (names IKE groups 22–24). Where
   TLS 1.3 impossible: TLS 1.2 + CNSA 1.0, recorded as an exception.
3. Stand up PQC-capable CAs/roots of trust (RSA-3072 or P-384 baseline).
4. Reissue X.509 certs, re-sign firmware/packages, update code signing.
5. Apply vendor updates to disable legacy defaults.
6. Isolate non-upgradable systems + deploy live detection of weak crypto.

Related 2026 policy: EO 14412 (Jun 22), OMB M-26-15 (Jun 24: agency migration
plans ~Oct 22, 2026; automated crypto discovery encouraged), NSPM-12 (Jun 12).
CISA "Product Categories for Technologies That Use PQC" (Jan 23, 2026) — Tier 1
PQC-widely-available: cloud, collaboration, browsers/servers, endpoint/data-at-
rest; Tier 2 transitioning: networking, OS, storage, IAM. ACDI strategy for
automated crypto discovery (GAO: only 1/24 agencies have complete inventory).

## 3. NIST IR 8547 — FINAL Oct 27, 2026

- Deprecated after 2030: ALL quantum-vulnerable public-key algorithms at EVERY
  approved key size (broadened from the 2024 draft's 112-bit-only scope): RSA,
  ECDSA, EdDSA, FF/ECC DH & MQV, RSA key transport.
- Disallowed after 2035.
- Symmetric: no transition for ≥128-bit primitives (AES-256, SHA-384 fine).
- NIST recommends ML-KEM-768 as the default param set.
- Federal deadlines (EO 14412 + M-26-15): HVA/high-impact key establishment by
  Dec 31, 2030; signatures by Dec 31, 2031; TLS 1.3 required by Jan 2, 2030.

## 4. International positions (brief)

- EU roadmap (Jun 2025, FAQ Apr 2026): national roadmaps/inventories by Dec 31,
  2026; high-risk migrated by Dec 31, 2030; all done by Dec 31, 2035;
  recommends standardized hybrids.
- UK NCSC (Mar 2025): discovery+plan by 2028; priority migration by 2031;
  complete by 2035. Oct 2026 TLS guidance endorses RFC 10024 hybrids and
  accepts pure ML-KEM.
- BSI TR-02102-1 v2026-01: quantum-safe mechanisms in HYBRID form; classical-
  only key agreement only until end 2031 (end 2030 very-high-protection).
- ANSSI: hybrid REQUIRED wherever PQ protection is claimed (phases 1–2); pure
  PQ optional ~post-2030.
- Practical synthesis: **hybrid is the correct default for general systems**;
  pure-ML-KEM/ML-DSA-87 profiles serve CNSA 2.0 / high-assurance targets.

## 5. Upstream component baselines

| Component | Threshold | Notes |
|---|---|---|
| OpenSSL | ≥3.5 (Apr 8, 2025) | ML-KEM/ML-DSA/SLH-DSA in default provider; default TLS 1.3 group list prefers `X25519MLKEM768`; client sends X25519MLKEM768+X25519 shares by default. Tuple syntax in group lists: `*` multi-share, `/` prefer-via-HRR. `openssl list -tls-groups -tls1_3`, `-kem-algorithms`. Native ML-DSA certs (`openssl req -newkey mldsa65`); no composite cert support. |
| OpenSSH | 9.0 sntrup761 default; 9.9 adds mlkem768x25519; **10.0 mlkem768x25519 default**; 10.1 WarnWeakCrypto warning on non-PQ KEX; 10.6 enables `ssh-mldsa44-ed25519` by default | ML-KEM code is self-contained (no OpenSSL dep). Upstream commit `5b63da24d393ec5f08ec4371e09b692fc86587a8` (Dec 3, 2026, OpenBSD-Commit-ID `c5bfb4c2067444ca95dd72cc4fd8ddd6e12a15c4`) switches `ssh-keygen`'s default generated key type to **ECDSA NIST P-384**. |
| GnuTLS | ≥3.8.9/3.8.10 | ML-KEM hybrids ONLY if built `--with-liboqs` (≤3.8.9) or `--with-leancrypto` (3.8.9+, required ≥3.8.10). ML-DSA in TLS ≥3.8.10. |
| strongSwan | ≥6.0.0 | RFC 9370 multi-KE (`ke1_mlkem768`, `x25519-ke1_mlkem768`); ML-KEM via `ml` plugin/Botan≥3.6/wolfSSL≥5.7.4/AWS-LC≥1.37; ≥6.0.2 adds OpenSSL 3.5 backend. |
| libreswan | 5.4 (Aug 13, 2026) | ML-KEM-768/1024 in IKE_SA_INIT/INTERMEDIATE (RFC 9370); needs NSS ≥3.118.1. `ike=aes_gcm256-sha2_512;dh19;addke1=ml_kem_768` hybrid, `kem=ml_kem_768` pure. PPK (RFC 8784) since 3.28. |
| Rosenpass | 0.2.x | PQ handshake (McEliece+Kyber hybrid) feeding WireGuard PresharedKey; needs 2 UDP ports (rp + wg). Packaged: nixpkgs, Arch, Alpine, ALT, FreeBSD ports. Debian/Ubuntu: static binaries only. |
| oqsprovider | 0.12.0 (Oct 2026) + liboqs 0.16.0 | Provider for OpenSSL ≥3.0: composite/hybrid certs (`p256_mldsa44`, `rsa3072_mldsa44`), Falcon, extra hybrid TLS groups. On OpenSSL 3.5, use for composite certs; native provider covers standard algs. |
| Go / Node / JDK / Python | 1.24 / 22.x (OpenSSL 3.5) / 27 & 25.0.5+ / any on 3.5 | Go default-on `X25519MLKEM768` (`GODEBUG=tlsmlkem=0` escape); JEP 527 hybrids JDK 27; Python `set_ecdh_curve()` pins classical — remove it; `set_groups()` needs Python 3.15. |
| Browsers | Chrome/Edge 131+, Firefox 132+, Safari 26 | All negotiate X25519MLKEM768 by default. No browser trusts PQ/hybrid certs publicly (CA/B ballot drafting; Chrome pursuing Merkle Tree Certs; private ML-DSA trust anchors in Chrome 150). S/MIME: CA/B SMC013 allows ML-DSA/ML-KEM S/MIME certs. |
| lighttpd | 1.4.83 (Jun 2026) | Adds X25519MLKEM768 to default groups. GnuTLS/mbedTLS builds can't. |
| RPM | 6.0 | RPMv6 multisig + OpenPGP v6/PQC keys; RHEL 10.1 tech-preview `rpmsign` + `sq` mldsa87. debs/apt: no PQ path yet (follows OpenPGP PQC draft; GnuPG 2.5 has composite ML-KEM encryption keys via LibrePGP, no ML-DSA signing). |
| DNSSEC | none of BIND/Unbound/Knot validate PQC | IANA alg 18 = MLDSA44 (draft). 1.1.1.1 validates since Sep 10, 2026. Big sigs force TCP fallback (RFC 9715 UDP ~1400B). |
| Kerberos | symmetric core safe (AES-256) | Exposure = PKINIT (DH/RSA, no PQ method) + TLS directory channels. |
| Disk enc (LUKS/GELI/ZFS) | no migration needed | Symmetric only; AES-256 ≈128-bit post-Grover. |

## 6. Distro support matrix

| OS | OpenSSL | OpenSSH | GnuTLS | Default PQC today? |
|---|---|---|---|---|
| Ubuntu 24.04 | 3.0.13 | 9.6p1 | 3.8.3 | SSH sntrup761 only; TLS no |
| Ubuntu 25.10 | 3.5.3 | 10.0p1 | 3.8.9 (no backend) | TLS+SSH default-on |
| Ubuntu 26.04 LTS | 3.5.5 | 10.2p1 | 3.8.12 (no backend) | Default-on + non-PQ KEX warning; PQ-only profile "in preparation" |
| Debian 12 | 3.0.2x | 9.2p1 (10.0p1 in bookworm-backports) | 3.7.9 | SSH sntrup761; TLS no (oqsprovider source build possible) |
| Debian 13 | 3.5.9–3.5.10 | 10.0p1 | 3.8.9 (no backend) | TLS+SSH default-on |
| Debian 14 (testing) | 3.6.5 | 10.6p2 | 3.8.14 (no backend) | Default-on + warning |
| RHEL 9 ≤9.6 | 3.2.x | 8.7p1 | 3.8.3 | sntrup761 via subpolicy only |
| RHEL 9.7 | 3.5.1 | 8.7p1 | 3.8.3 | opt-in `DEFAULT:PQ` |
| RHEL 9.8 | 3.5.x | 8.7p1 (+mlkem backport RHBA-2026:18629) | 3.8.10 (ML-KEM/ML-DSA via policy) | opt-in `DEFAULT:PQ` |
| RHEL 10.0 | 3.5.x | 9.9p1 | 3.8.x+leancrypto | tech preview `crypto-policies-pq-preview` + `DEFAULT:TEST-PQ` |
| RHEL 10.1+ | 3.5.x | 9.9p1 (10.2 adds NIST hybrids) | 3.8.x | **PQC on in ALL policies**; `NO-PQ` disables; TEST-PQ = pure ML-KEM; hybrid works in FIPS |
| RHEL 10.3 (Nov 12, 2026) | 3.5.9 | 9.9p1 | 3.8.x | + libreswan 5.4 IKEv2 ML-KEM; liboqs 0.12 in AppStream |
| SLES 15 SP6 | 3.1.4 | 9.6p1 | 3.8.x | sntrup761 default via crypto-policies |
| SLES 15 SP7 | 3.2.3→3.5.0 maint update | 9.6p1 | 3.8.x | TLS ML-KEM + mlkem768x25519 via crypto-policies update (SUSE-RU-2026:4110-1) |
| SLES 16.0 / Leap 16.0 (GA Nov 4, 2025) | 3.5.0 | 10.0p2 | 3.8.10 + leancrypto | PQC on by default |
| SLES 16.1 (GA Nov 10, 2026) | 3.5.x | 10.x | 3.8.x | Hybrid ML-KEM + pure ML-DSA default; ML-DSA kernel-module signing; pqcverification-zypp-plugin |
| openSUSE Tumbleweed | 3.5.3 | 10.6p2 | 3.8.13 | Full PQC defaults |
| FreeBSD 14.3 | 3.0.16 | 9.9p2 | ports 3.8.13 | SSH mlkem supported (sntrup preferred); TLS no |
| FreeBSD 14.4 (Mar 2026) | 3.0.20 | 10.0p2 | ports | SSH mlkem768x25519 **default**; TLS via openssl-oqsprovider port |
| FreeBSD 15.x (15.0 Dec 2025, 15.1 Jun 2026) | 3.5.x in base | 10.0p2 | ports | **TLS+SSH default-on in base**; official pkgs link base OpenSSL |
| NetBSD 10.x (10.2 Sep 2026) | 3.0.21 | 9.6 | pkgsrc | sntrup761 default; mlkem via pkgsrc openssh/oqs-provider |
| NetBSD 11.x (11.0 Aug 2026, 11.1 Nov 2026) | 3.5.7+ | 10.3/10.6 | pkgsrc | **Default-on in base** |

Per-OS packaging notes:
- Debian/Ubuntu: NO leancrypto in archive (ITP #1109762) → GnuTLS has no usable
  PQC there; no liboqs/oqsprovider packages → source builds needed on old LTS.
  bookworm-backports has openssh 10.0p1 (mlkem SSH without dist-upgrade).
- RHEL: `update-crypto-policies --set DEFAULT:PQ` (9.7+), `DEFAULT:TEST-PQ`
  (10.0 preview / pure on 10.1+), `DEFAULT:NO-PQ` to disable. libreswan is the
  only supported IPsec; strongSwan via EPEL.
- SUSE: uses Fedora-style crypto-policies; strongSwan 6.0.4 via OBS
  `network:vpn`; no libreswan (dropped).
- FreeBSD 14→15: base OpenSSL 3.0 is EOL upstream (Sep 7, 2026) — crypto reason
  to move to 15. ports: security/openssl-oqsprovider 0.12.0, liboqs 0.16.0,
  strongswan 6.1.0, net/rosenpass 0.2.3. IKE not in base (use strongSwan).
- NetBSD: base IKE is abandoned IKEv1 `racoon` (IKEv1, upstream dead since
  2014, known issues — recommend containment/replacement); pkgsrc-wip
  strongSwan 5.7.1 too old; build strongSwan 6.x or libreswan 5.4+ from source;
  rosenpass unpackaged. oqs-provider 0.10.0 in pkgsrc for base-3.0 systems.

## 7. Operational gotchas

1. **Pinned curve lists silently kill PQC**: `ssl_ecdh_curve X25519:...`,
   `set_ecdh_curve("prime256v1")`, Postfix `tls_eecdh_auto_curves`, copied
   `KexAlgorithms` hardening lines. Audit/remove before enabling.
   On nginx ≥1.11 `ssl_ecdh_curve auto` (default) already passes the PQC-
   preferring OpenSSL list through. Adding PQ groups on OpenSSL <3.5 passes
   configtest but fails at service start — check the linked library
   (`nginx -V`, `ldd mod_ssl.so`), not `openssl version`.
2. **ClientHello fragmentation**: X25519MLKEM768 share = 1,216 B → CH spans
   multiple segments; broken middleboxes/single-read servers drop connections
   (tldr.fail class). Keep X25519 fallback in group lists; monitor rollout.
3. **IKEv2**: IKE_SA_INIT can't fragment before auth → ML-KEM (esp. -1024)
   must ride IKE_INTERMEDIATE after a small classical first KE (`ke1_` /
   `addke1=` slots).
4. **ML-KEM-768 is computationally FASTER than X25519**; median TLS handshake
   penalty ≈ 6.8 ms (~9%), mostly packet size; tail latency amplifies with
   loss.
5. **SSH KEX solved, signatures frontier**: only `ssh-mldsa44-ed25519`
   composite host-key sig in OpenSSH 10.6 (the sole sanctioned EdDSA
   use — composite, so its security doesn't rest on Ed25519 alone);
   standalone Ed25519 keys are DEPRECATED — classical signature
   fallback is `ecdsa-sha2-nistp384`; PuTTY/git forges don't implement
   composite sigs.
6. **Hybrid vs pure**: default hybrid; pure-ML-KEM/ML-DSA-87 profiles for
   CNSA 2.0/NSS targets; no authority has a deadline to STOP hybrid.
7. **FIPS**: hybrid ML-KEM works in FIPS mode on RHEL 10.1+/SLE 16
   (Secp256r1MLKEM768); pure PQC primitives not yet FIPS-140-3 validated.
8. **Classical fallback floor = 384-bit NIST curves.** Where RFC 10024
   hybrid groups cannot be used at all (old libraries, TLS 1.2-only
   peers, protocols with no PQ path), the sanctioned classical floor is
   CNSA 1.0: ECDHE/ECDSA P-384 (secp384r1 / ecdh-sha2-nistp384 /
   ecdsa-sha2-nistp384), AES-256-GCM, SHA-384, RSA-3072 minimum —
   NOT P-256 or smaller. **Project policy: standalone Ed25519/EdDSA is
   hard-deprecated entirely** — no new issuance, and existing Ed25519
   host/user keys are flagged for rotation to `ecdsa-sha2-nistp384`.
   Sole exception: the composite `ssh-mldsa44-ed25519` (Ed25519 is
   embedded by spec and its security doesn't rest on it alone).
   `X25519` (ECDH) is UNAFFECTED — still required in KEX/group
   fallback lists for interop. Upstream OpenSSH reinforced this
   direction on Dec 3, 2026 by switching `ssh-keygen`'s default
   generated key type to ECDSA NIST P-384
   (https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8).
   NSA's advisory explicitly flags EdDSA and curves other than P-384/P-521
   as algorithms to replace.
9. **DNSSEC/PKI**: PQ sigs exceed UDP budget (TCP fallback mandatory);
   composite-cert OIDs may still shift until RFC publication — deploy
   composite certs in private/test PKI only.

## 8. Verification tooling

- `openssl s_client -groups X25519MLKEM768 -tls1_3 -connect h:443` →
  "Negotiated TLS1.3 group: X25519MLKEM768"
- `openssl list -kem-algorithms`, `-tls-groups`, `-signature-algorithms`
- `ssh -Q kex`, `sshd -T | grep kexalgorithms`, `ssh -G host | grep kex`,
  `ssh -v h 2>&1 | grep 'kex: algorithm'`; nmap `ssh2-enum-algos`
- testssl.sh 3.2+ detects PQ KEMs/ML-DSA, flags missing KEMs (3.2.3+)
- cdxgen CBOM generation (crypto inventory; `nistQuantumSecurityLevel`)
- Rosenpass check: `rp` daemon + `wg show` preshared key presence
- strongSwan: `swanctl --list-sas` shows `KE1_ML_KEM_768`; libreswan
  `ipsec whack --status`
