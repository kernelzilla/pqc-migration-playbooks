---
name: 10-inventory
order: 10
depends_on: [00-shared-context]
delivers: [roles/inventory/, playbooks/inventory.yml, scripts/crypto-audit.sh]
---
# Phase 1 — Cryptographic inventory role and audit script

## Objective

Generate the **`inventory` role**, its playbook, and a standalone audit
script that implement **action 1 of the NSA December 2026 CSA "Immediate
Actions to Push Toward Post-Quantum" (PP-26-4956)**: enumerate every place a
host uses cryptography — TLS, IPsec, SSH, PKI, code signing, Wi-Fi, identity —
record the algorithms in use for key establishment, signatures, and
certificates, and flag the assets that are **long-lived, mission-critical, or
internet-facing** first.

This is the first phase of the conversion pipeline and is **strictly
read-only**: it changes nothing on the target host except writing report
artifacts into a writable output directory. Everything downstream (TLS, SSH,
VPN, PKI, platform policy, verification, containment) consumes its output
schema, so the schema must be explicit, versioned, and documented.

Before writing any code: read `docs/pqc-research-digest.md` and `AGENTS.md` in
full, and apply every rule in the prepended `00-shared-context.md`
(shared-facts baseline, `pqc_` variable conventions, tag set, skip-not-fail
behavior).

## Context and facts

- The inventory implements CSA step 1 verbatim: "Inventory all crypto (TLS,
  IPsec, SSH, PKI, code signing, Wi-Fi, identity); flag
  long-lived/mission-critical/internet-facing first." (digest §2)
- Quantum-vulnerable algorithm classes to detect and flag (NIST IR 8547,
  digest §3): RSA, ECDSA, EdDSA/Ed25519, finite-field and elliptic-curve DH &
  MQV, RSA key transport — **at every key size** (deprecated after 2030,
  disallowed after 2035).
- Quantum-safe targets to record where already present (digest §1/§5):
  ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA, `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`,
  `sntrup761x25519-sha512`, IKEv2 ML-KEM KEs, `ssh-mldsa44-ed25519`.
- Symmetric-only mechanisms need no migration (digest §3/§5): AES-256,
  SHA-384+, disk encryption (LUKS/GELI/ZFS native) → classify as
  `symmetric_safe`, not as a gap. Kerberos' symmetric core is safe; **PKINIT
  and TLS directory channels are quantum-exposed** → flag when detected.
- Version floors that determine capability (digest §5): OpenSSL ≥3.5 for
  native ML-KEM/ML-DSA; OpenSSH 9.9 for mlkem KEX / 10.0 for default-on;
  GnuTLS ≥3.8.10 with leancrypto; strongSwan ≥6.0.0; libreswan ≥5.4 +
  NSS ≥3.118.1; oqsprovider 0.12.0+liboqs 0.16.0.
- Critical detection nuance (digest §7): a daemon's crypto capability is
  determined by the **libraries it links**, not the `openssl` CLI version —
  record `nginx -V` build info and `ldd`/`objdump` output for TLS modules
  (e.g. `mod_ssl.so`) alongside package versions.
- Effective SSH configuration comes from `sshd -T` (and client `ssh -G`), not
  from parsing `sshd_config` — include/config fragments make static parsing
  unreliable.
- OS coverage: all six families in the shared OS matrix (Ubuntu 24.04/25.10/
  26.04+, Debian 12/13/14, RHEL/EL 9–10 + clones, SLES 15SP6+/16/Leap/
  Tumbleweed, FreeBSD 14/15, NetBSD 10/11). Package managers: apt, dnf,
  zypper, pkg (FreeBSD), pkgin/pkgsrc + base versions (NetBSD).
- GAO/OMB context worth surfacing in the report header: agencies are mandated
  to automate crypto discovery (OMB M-26-15, ACDI strategy) — the JSON output
  is designed to be aggregateable into a fleet-wide CBOM.

## Deliverables

1. **`roles/inventory/`** — full role layout:
   - `tasks/main.yml` orchestrating per-subsystem task files
     (`tasks/versions.yml`, `tasks/ssh.yml`, `tasks/tls.yml`,
     `tasks/ipsec.yml`, `tasks/pki.yml`, `tasks/packages.yml`,
     `tasks/diskenc.yml`, `tasks/identity.yml`, `tasks/report.yml`).
   - `handlers/main.yml` — present but only for artifact-rotation no-ops; the
     role must never restart anything.
   - `templates/inventory.json.j2` — per-host machine-readable report.
   - `templates/inventory.md.j2` — human-readable, CBOM-style summary table.
   - `defaults/main.yml`, `vars/` (per `ansible_os_family` package-name
     maps), `meta/main.yml`, `README.md` (with a Rollback section explaining
     "this role makes no changes; rollback = delete `pqc_inventory_dir`"),
     and `files/` for any helper (e.g. a small `ldd`-fallback shell snippet
     for minimal BSD installs).
2. **`playbooks/inventory.yml`** — runs the role against `all` (or
   configurable `pqc_inventory_hosts`), `gather_facts: true`, tags
   `inventory`, and fetches consolidated reports back to
   `pqc_controller_report_dir` on the control node.
3. **`scripts/crypto-audit.sh`** — a standalone, read-only **portable POSIX
   `sh`** audit script that works on all six OS families **without Ansible,
   Python, or bash**. It emits the same JSON schema (subset where tools are
   absent) plus a text summary to stdout/`pqc_inventory_dir`.
4. **`roles/inventory/molecule/default/`** — Molecule scenario (Docker
   driver, at minimum debian12/ubuntu2404/rockylinux9 platforms) asserting
   the reports are produced, the JSON validates, and a second converge shows
   zero changes.

## Requirements

1. **Read-only guarantee.** The role and script must not install packages,
   restart or reload services, edit config files, enable/disable anything, or
   touch the firewall. The only writes permitted are report artifacts under
   `pqc_inventory_dir` (default `/var/lib/pqc-inventory`) and fetched copies
   on the controller. Every task carries `changed_when: false` or writes only
   under `pqc_inventory_dir`; the playbook must pass `--check` identically to
   a real run.
2. **Detect-before-collect, skip-not-fail.** Every probe first checks that
   the tool/file exists (`command -v`, `stat`). A missing component records
   `"status": "not_detected"` in the findings — it never fails the run unless
   `pqc_strict: true` (in which case a missing *core* tool like `openssl`
   fails loudly).
3. **Component versions.** Record name + version + source (package manager
   vs base vs ports vs source build) for: OpenSSL/LibreSSL, OpenSSH
   (client + daemon), GnuTLS, NSS, strongSwan, libreswan, WireGuard tools,
   Rosenpass, GnuPG, liboqs/oqsprovider, Java runtime(s), Go toolchain if
   present, Python + its `ssl.OPENSSL_VERSION`, and the kernel crypto
   relevant items (`uname -r`, FIPS mode flag on Linux/RHEL via
   `/proc/sys/crypto/fips_enabled`).
4. **Effective SSH configuration.** Capture `sshd -T` output (with a
   `-C user=...,host=...,addr=...` connection spec when needed) and extract
   `kexalgorithms`, `hostkeyalgorithms`, `pubkeyacceptedalgorithms`,
   `ciphers`, `macs`, plus the list of deployed host-key files and their
   types. Also capture `ssh -Q kex` capability. Classify whether
   `mlkem768x25519-sha256` or `sntrup761x25519-sha512` appears.
5. **TLS surface.** (a) Enumerate listening TCP sockets via `ss -tln` with a
   portable `netstat -an`/`lsof` fallback for BSDs; flag each listener as
   internet-facing when it binds a non-loopback/non-link-local address.
   (b) For each TLS-ish listener (configurable port hint list
   `pqc_inventory_tls_ports`, default 443,853,8443,993,995,465 + detected
   service configs), probe with
   `openssl s_client -connect 127.0.0.1:PORT -tls1_3 -brief` and record
   negotiated protocol/group where the handshake succeeds — record failures
   as `probe_failed`, never fatal. (c) Capture
   `openssl list -tls-groups -tls1_3`, `-kem-algorithms`, and
   `-signature-algorithms` capability lists.
6. **Linked-library detection.** For each detected TLS-serving daemon
   (nginx, apache/httpd, haproxy, lighttpd, postfix, dovecot), record
   `DAEMON -V`/`DAEMON -v` build output **and** the OpenSSL/GnuTLS/NSS
   libraries its TLS modules link, via `ldd` with `objdump -p`/`readelf -d`
   fallbacks (covers static/BSD cases). This — not `openssl version` — is the
   capability signal (digest §7.1); store the resolved library path +
   version.
7. **Pinned-config hazards.** Grep target configs for known PQC-killing pins
   (`ssl_ecdh_curve`, `tls_eecdh_auto_curves`, `KexAlgorithms`,
   `set_ecdh_curve`) in the standard config locations per OS, and record each
   hit as a `hazard` finding with file:line. Non-fatal by design.
8. **Package inventory.** Query the OS package manager (apt: `dpkg-query`;
   dnf: `rpm -qa`; zypper: `rpm -qa`; FreeBSD: `pkg info`; NetBSD: `pkg_info`
   + base `openssl`/`sshd` versions) for a defined crypto package list per
   `vars/` map; record name+version for every match.
9. **IPsec / VPN surface.** Detect and record: strongSwan (`swanctl`,
   `ipsec.conf`, `swanctl.conf`, version), libreswan (`ipsec`, version),
   WireGuard (kernel module/`wg` tool/interfaces), Rosenpass (`rp` binary,
   service), OpenVPN presence, kernel XFRM state (`ip xfrm state`, BSD
   `setkey -DP`), and NetBSD `racoon` (flag `quantum_vulnerable` +
   `legacy` — abandoned IKEv1, digest §6).
10. **PKI / certificates.** Enumerate system trust stores per OS
    (`/etc/ssl/certs`, `/etc/pki/tls/certs`, `/usr/local/share/certs`,
    `/etc/openssl/certs`) and certs under `pqc_inventory_cert_paths`
    (configurable, default empty); for each found cert record subject, issuer,
    signature algorithm, key algorithm/size, and notAfter — via
    `openssl x509 -noout`. Classify each signature alg (e.g.
    `sha256WithRSAEncryption` → `quantum_vulnerable`; `mldsa*` →
    `pqc_native`). Cap per-path scan count (`pqc_inventory_cert_scan_limit`,
    default 200) for safety.
11. **Code-signing surface.** Record presence/capability of RPM signing
    (`rpmsign`, RPM version — RPM 6.0 adds RPMv6 multisig + OpenPGP
    v6/PQC keys; on RHEL 10.1 `rpmsign` + `sq` mldsa87 is the
    tech-preview PQ path),
    `dpkg-sig`/`debsign`, GnuPG version, `sq` presence, and kernel
    module-signing evidence (`/proc/keys` or modinfo signing fields on
    Linux; NetBSD veriexec, FreeBSD kernel signing notes). Record only —
    no signing config changes.
12. **Wi-Fi / identity.** Best-effort detection: `wpa_supplicant`/`hostapd`
    config presence (record cipher suite selections if parseable),
    Kerberos/sssd/FreeIPA presence, PKINIT indicators (krb5 PKINIT plugin
    files), and LDAP directory TLS usage. Mark this subsystem
    `"coverage": "best_effort"`.
13. **Disk encryption.** Detect LUKS (`cryptsetup`/`lsblk -o TYPE,FSTYPE`),
    GELI (`geli status`/`geom`), ZFS native encryption (`zfs get encryption`),
    and plain ciphertext ZFS; classify all as `symmetric_safe` and record the
    type. Never attempt to open, test, or modify volumes.
14. **Classification.** Every finding carries
    `classification` ∈ `pqc_native | hybrid_capable | classical_only |
    quantum_vulnerable | symmetric_safe | unknown` plus a `rationale`
    string. Rules: PQ-only algs → `pqc_native`; PQ+classical hybrids and
    stacks at/above version floors → `hybrid_capable`; quantum-vulnerable
    public-key algs (RSA/ECDSA/EdDSA/DH) → `quantum_vulnerable`;
    symmetric-only → `symmetric_safe`; indeterminate → `unknown`.
15. **Prioritization flags.** Findings get boolean `internet_facing`
    (auto from listeners), `long_lived` and `mission_critical` (from
    operator-supplied `pqc_inventory_critical_services` list of service/host
    patterns + cert `notAfter` > 2030-12-31 → `long_lived`), and a computed
    `priority` (`critical|high|medium|low`): internet-facing +
    quantum_vulnerable → `high`; + long_lived or mission_critical →
    `critical`. Report renders flagged-first.
16. **Outputs.** Per host write both
    `inventory-<hostname>-<timestamp>.json` and `.md` under
    `pqc_inventory_dir`, mode `0640`, owned appropriately. JSON must carry a
    top-level `"schema_version": "1.0"`, `host`, `os` facts block,
    `generated_at`, and a `findings[]` array where each item has `domain`
    (tls|ssh|ipsec|pki|code_signing|wifi|identity|diskenc|package|hazard),
    `component`, `version`, `classification`, `rationale`, `flags`, and
    `details`. The playbook additionally fetches each JSON to
    `pqc_controller_report_dir/inventory/`. Document the schema in the role
    README — downstream prompts depend on it.
17. **`pqc_dry_run` semantics.** With `pqc_dry_run: true` (or under
    `--check`), the role collects facts but writes reports only to a tmpdir
    and still registers `pqc_verify_results.inventory` — no persistent
    artifacts. It always registers
    `pqc_verify_results.inventory = {report_json: ..., host: ...,
    findings_count: ..., critical_count: ...}` per shared-context rule 12,
    and exposes `pqc_inventory_findings` (the normalized finding dicts) plus
    `pqc_inventory_capable` (per-component capability booleans) as
    domain-scoped facts under the same rule.
18. **`scripts/crypto-audit.sh`**: POSIX `sh` (`#!/bin/sh`, no bashisms —
    must pass `dash -n`/`sh -n`); works without Ansible; detects OS and
    package manager at runtime; runs unprivileged with reduced coverage
    (prints a notice listing skipped root-only checks); performs the same
    probe categories as requirements 3–13 where tools exist; writes
    `crypto-audit-<hostname>-<timestamp>.json` (same schema) + text summary
    to `$PQC_INVENTORY_DIR`/`./` default; exits 0 on success, 1 on usage
    error, never on missing tools; supports `-o DIR`, `-q`, `-h`.
19. **Tags and toggles.** All tasks tagged `inventory`; role is a no-op when
    `pqc_inventory_enabled: false` or `pqc_enabled: false`; honors
    `pqc_strict` per rule 2.
20. **Role housekeeping.** `meta/main.yml` (galaxy_info, min ansible-core
    2.16), `defaults/main.yml` documenting every var, README with
    requirements/variables/example/rollback/license sections, `molecule`
    scenario per deliverable 4.

## Acceptance criteria

1. `ansible-playbook -i <test inventory> playbooks/inventory.yml` completes
   on at least one host per OS family in the support matrix with **zero
   failed and zero changed** tasks (other than report-file writes under
   `pqc_inventory_dir`, which report `changed` honestly but mutate nothing
   outside the dir).
2. Re-running the playbook produces no diffs except timestamps (idempotent);
   `--check` runs clean.
3. The emitted JSON parses (`python3 -m json.tool` or `jq`), contains
   `schema_version`, `findings[]` with the required fields, and includes at
   least: component versions, sshd effective config, listener list, package
   list, disk-encryption classification.
4. A host missing e.g. GnuTLS/libreswan records `not_detected`, does not
   fail, and (with `pqc_strict: false`) emits a skip warning.
5. `sh scripts/crypto-audit.sh -o /tmp/x` succeeds under `dash` and `sh` on
   Linux, FreeBSD, and NetBSD, produces schema-matching JSON, and makes no
   modifications outside its output dir (verifiable via
   `find / -newermt ...` or fs snapshot diff in molecule).
6. `molecule test` for the role passes.
7. `yamllint`/`ansible-lint` clean on all generated YAML.

## Out of scope

- Any remediation, hardening, or configuration change — that belongs to
  prompts 20–80.
- External/network-wide scanning of remote endpoints (the inventory probes
  local listeners only); fleet aggregation/ dashboards beyond fetching
  per-host reports (controller-side rollup is a packaging concern in
  prompt 90).
- Deep CBOM standards conformance (CycloneDX/cdxgen integration may be noted
  as a roadmap item in the README but is not implemented here).
- Vulnerability scoring/CVSS, exploit intelligence, or asset discovery
  beyond crypto enumeration.
- Upgrading any package or base system.
