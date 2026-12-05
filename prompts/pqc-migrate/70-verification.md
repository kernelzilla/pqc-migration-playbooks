---
name: 70-verification
order: 70
depends_on: [00-shared-context, 10-inventory]
delivers: [roles/verify/, playbooks/verify.yml, scripts/pqc-report.sh, molecule/shared/testinfra/, docs/verification.md]
---
# End-to-end verification role + test harness

## Objective

Generate the verification layer for `fluxcapacitor.pqc`: a standalone
`verify` role, a top-level `playbooks/verify.yml`, a per-host shell
reporter `scripts/pqc-report.sh`, a shared molecule/testinfra assertion
library consumed by every platform/component role's molecule scenario, and
`docs/verification.md`. The layer answers one question per host, with
evidence: **"which crypto surfaces actually negotiate post-quantum
algorithms right now, and which still don't?"** — asserting *negotiated*
algorithms (per AGENTS.md rule 6: verify, don't assume), never just config
file contents.

`00-shared-context.md` is prepended: reuse the `pqc_*` variable contract,
tags (esp. `verify`), collection layout, and the `pqc_surfaces[]` /
`pqc_platform_facts` contract emitted by the platform roles (FreeBSD 63,
NetBSD 64, and the Linux platform roles). This prompt is ordered last
(order 70) so all conversion roles exist before it; it must consume —
never mutate — the outputs of those roles.

## Context and facts

- `docs/pqc-research-digest.md` §8 is the authoritative verification
  command baseline — use every listed probe: `openssl s_client -groups
  X25519MLKEM768 -tls1_3 -connect h:443` → parse "Negotiated TLS1.3
  group"; `openssl list -kem-algorithms` / `-tls-groups` /
  `-signature-algorithms`; `ssh -Q kex`, `sshd -T | grep kexalgorithms`,
  `ssh -G host | grep kex`, `ssh -v h 2>&1 | grep 'kex: algorithm'`,
  nmap `ssh2-enum-algos`; testssl.sh 3.2+ (3.2.3+ flags missing KEMs)
  JSON output; `swanctl --list-sas` shows `KE1_ML_KEM_768`; libreswan
  `ipsec whack --status`; rosenpass check = `rp` daemon running + `wg
  show` preshared-key presence.
  **Version gating on these probes**: `openssl list -tls-groups` exists
  only on ≥3.5 (`-kem-algorithms` works on all 3.x; the
  `-signature-algorithms` list option needs ≥3.4); `s_client -groups
  <pq-name>` requires the group to exist in the *client's* OpenSSL
  (native ≥3.5, or oqsprovider active for `x25519_mlkem768`-style
  names); `sshd -T` run as root requires a `-C` connection spec. A
  probe the local toolchain cannot express → `unmeasured` with a
  reason, never `classical-only`.
- Classification vocabulary (shared contract, must match everywhere):
  `pq-ready` (pure or standards-track PQ negotiated — e.g. pure MLKEM
  group or mlkem768x25519 with no classical fallback required),
  `hybrid` (RFC 10024 hybrid group or mlkem768x25519-sha256 negotiated —
  the correct default), `classical-only` (X25519/P-256/RSA-era
  algorithms only), `contained` (known-weak surface deliberately
  isolated/flagged, e.g. NetBSD racoon), `unmeasured` (probe impossible
  — service absent, port closed, no creds). Note: `mlkem768x25519` is a
  hybrid — report it `hybrid`; `sntrup761x25519` is a non-NIST PQ hybrid
  — report `hybrid` with a `non_nist: true` field.
- CBOM-style report fields: borrow cdxgen's `nistQuantumSecurityLevel`
  concept — each surface gets `algorithm`, `classification`,
  `nistQuantumSecurityLevel` (NIST PQC categories: ML-KEM-512-class →
  `128`, ML-KEM-768-class → `192`, ML-KEM-1024-class → `256`;
  `0`/`classical` for classical-only), `evidence` (the parsed probe
  output line), `floor_met` (bool), `remediation`.
- Non-disruption proof is a first-class deliverable: with the **hybrid**
  profile deployed, a classical-only client MUST still connect
  (X25519-only `s_client` probe succeeds); with a **pure** profile it
  must fail-or-warn by design. Both directions are tested.
- Gate semantics: `pqc_verify_fail_on_classical` (default `false`)
  toggles whether remaining `classical-only`/`contained` surfaces raise
  an Ansible `fail` (CI gate) or a `debug`-level warning + report entry
  (rollout mode). `pqc_strict` from shared context still applies.
- AGENTS.md: the verify layer is read-only on hosts (probes +
  `sshd -T`-style effective-config reads + package queries); it writes
  only reports (controller-side or `pqc_report_dir`-style output dir,
  var-controlled); `--check` safe; idempotent by nature; tag `verify`
  on everything.

## Deliverables

1. `roles/verify/` — the assertion role: `tasks/main.yml` orchestrating
   per-surface task files (`tls.yml`, `ssh.yml`, `vpn.yml`,
   `packages.yml`, `effective_config.yml`, `report.yml`,
   `negative_tests.yml`); `defaults/main.yml` (all `pqc_verify_*` vars);
   `library/` or `filter_plugins/` for the group/classification parsing
   helpers if a task-level implementation gets unwieldy;
   `templates/pqc-readiness.json.j2` and `pqc-readiness.md.j2`;
   `meta/main.yml`; `molecule/default/`; `README.md`.
2. `playbooks/verify.yml` — standalone playbook: targets a
   `pqc_verify_hosts` group (default `all`), runs the inventory role
   (read mode) then `roles/verify`, aggregates per-host JSON fragments on
   the controller into a fleet-wide `pqc-readiness-fleet.json` +
   `pqc-readiness-fleet.md` under `pqc_verify_report_dir`.
3. `scripts/pqc-report.sh` — POSIX-sh (must run on FreeBSD/NetBSD base
   sh and Linux dash/bash — no bashisms, no GNU-only flags without
   fallback) standalone reporter for hosts where Ansible can't reach:
   probes TLS/SSH/VPN/package floors locally, emits the same JSON schema
   to stdout or `--out`, plus `--markdown` mode; exit codes: 0
   pq-ready/hybrid-clean, 1 classical found (only with `--fail-on-classical`,
   matching `pqc_verify_fail_on_classical`), 2 usage/environment error.
4. `molecule/shared/testinfra/` — shared assertion library
   (`conftest.py` fixtures + `test_pqc_tls.py`, `test_pqc_ssh.py`,
   `test_pqc_packages.py`, `test_pqc_report.py`) that every role's
   molecule scenario imports/symlinks, plus `docs/molecule-matrix.md`
   guidance embedded in `docs/verification.md` or standalone.
5. `docs/verification.md` — the operator/CI guide: probe reference,
   classification definitions, report schema, gate semantics, molecule
   matrix, GitHub Actions skeleton, and how `pqc-report.sh` is used
   out-of-band.

## Requirements

1. **TLS assertion library** (`tasks/tls.yml` + testinfra twin):
   a. For each discovered TLS endpoint (from inventory facts /
      `pqc_verify_tls_endpoints` list of `host:port` pairs, default
      auto-detected listeners for nginx/apache/haproxy/lighttpd/postfix
      465+587 — submission/587 needs `-starttls smtp`, 465 is implicit
      TLS): run `openssl s_client -groups <pq-group> -tls1_3 -connect
      <ep> -servername <sni>` (native name `X25519MLKEM768` on openssl
      ≥3.5; oqsprovider name `x25519_mlkem768` on 3.0.x+oqsprovider) and
      parse the `Negotiated TLS1.3 group:` / `Server Temp Key` line.
      Hybrid group ∈ {X25519MLKEM768, SecP256r1MLKEM768,
      SecP384r1MLKEM1024, x25519_mlkem768, p256_mlkem768,
      p384_mlkem1024, x448_mlkem768} → `hybrid`; pure ∈ {MLKEM512/
      768/1024, mlkem512/768/1024} → `pq-ready`; else `classical-only`.
      If the *client* openssl cannot express the group (`unable to set
      group list` at SSL_CTX setup — e.g. a base-3.0 BSD host without
      oqsprovider), mark `unmeasured` with reason "local client lacks
      ML-KEM groups" — never `classical-only`.
   b. When `testssl.sh` ≥3.2 is present (`pqc_verify_use_testssl`, default
      auto-detect): run `testssl.sh --jsonfile-pretty` and merge its
      KEM/ML-DSA findings into the report (missing-KEM flags per 3.2.3+).
   c. Endpoint unreachable → `unmeasured` (never `classical-only` — a
      closed port is not evidence of weak crypto).
2. **SSH assertion library** (`tasks/ssh.yml`):
   a. Client-side probe `ssh -v -oKexAlgorithms=mlkem768x25519-sha256
      -oStrictHostKeyChecking=accept-new <host> true` → parse `kex:
      algorithm:` / `peer server KEXINIT` lines → classification
      (mlkem768x25519 → `hybrid`; sntrup761 → `hybrid`+`non_nist:true`;
      curve25519/dh-* only → `classical-only`). Requires an ssh client
      ≥9.9 — older clients (NetBSD 10 base 9.6, FreeBSD ≤14.2 base ≤9.8)
      reject the option (`Bad SSH2 KexAlgorithms`) → `unmeasured` with a
      hint to probe via a pkgsrc/ports openssh client, corroborated by
      the server-side evidence in (b).
   b. Server-side effective config `sshd -T -C
      user=root,host=x,addr=1.2.3.4 | grep -i kexalgorithms` (a `-C`
      connection spec is required when run as root; and `ssh -Q kex`
      capability list) recorded as evidence; when nmap
      is available, `nmap --script ssh2-enum-algos -p <port>` corroborates
      (optional, `pqc_verify_use_nmap`).
   c. Fallback when ssh probe impossible → `unmeasured`, not failure.
3. **VPN assertions** (`tasks/vpn.yml`): strongSwan → `swanctl
   --list-sas` prints the main (IKE_SA_INIT) KE then `/KE<n>_<method>`
   suffixes for RFC 9370 additional exchanges — e.g.
   `AES_GCM_16-256/PRF_HMAC_SHA2_256/CURVE_25519/KE1_ML_KEM_768`.
   Classification: a classical main KE (`CURVE_25519`/`ECP_*`/`MODP_*`)
   + any `/KE\d+_ML_KEM_` suffix → `hybrid` (the standard deployment —
   note `KE1_ML_KEM_1024` is also hybrid); the main KE itself
   `ML_KEM_*` with no classical KE → `pq-ready`; no `ML_KEM` token
   anywhere → `classical-only` if SAs exist else `unmeasured`.
   libreswan → `ipsec whack --status` equivalent parse; rosenpass+wg →
   `rp` daemon presence + `wg show <iface>` non-empty preshared key per
   peer → `hybrid`, missing PSK → `classical-only`.
4. **Package/version-floor assertions** (`tasks/packages.yml`): compare
   installed OpenSSL/OpenSSH/strongSwan/oqsprovider/liboqs/GnuTLS versions
   against the digest §5/§6 floors (OpenSSL ≥3.5 native or provider path
   on ≥3.0; OpenSSH ≥9.9 mlkem-capable / ≥10.0 default; strongSwan ≥6.0.0
   / ≥6.0.2-openssl-backend; liboqs 0.16.0; oqsprovider 0.12.0 or
   NetBSD's 0.10.0; testssl ≥3.2.3). Floors live in
   `vars/floors.yml` keyed by distro so platform prompts can extend them.
   `floor_met: false` → `classical-only`/`contained` + remediation string.
5. **Effective-config greps** (`tasks/effective_config.yml`): read-only
   greps that corroborate negotiation evidence — sshd_config
   `KexAlgorithms` order, openssl.cnf `provider_sect` activation,
   nginx `ssl_ecdh_curve`/Groups directives, DEFAULT_VERSIONS/mk.conf
   ssl pins on BSDs. These are *evidence fields*, never the sole basis
   of a classification.
6. **Consolidated per-host report** (`tasks/report.yml` + templates):
   a. Emit `<report_dir>/pqc-readiness-<inventory_hostname>.json` and
      `.md` with schema: `host`, `timestamp`, `os` facts, `surfaces[]`
      (each: `name`, `category` tls/ssh/ipsec/wireguard/pki/packages,
      `algorithm`, `classification`, `nistQuantumSecurityLevel`,
      `evidence`, `floor_met`, `remediation`), `summary` counts per
      classification, `overall` = worst-severity classification with
      `pq-ready` > `hybrid` > `contained` > `classical-only` precedence
      and `unmeasured` EXCLUDED from the ordering (it gates only via
      `pqc_verify_fail_on_unmeasured`/`pqc_strict`, never by itself —
      document this), and `gates` (which vars were set).
   b. `playbooks/verify.yml` additionally merges host fragments into
      `pqc-readiness-fleet.json|.md` on the controller (delegate_to
      localhost, idempotent re-runs).
   c. `scripts/pqc-report.sh` emits the identical JSON schema from a
      single host with zero Ansible dependency.
7. **Negative tests** (`tasks/negative_tests.yml`, tag `verify`,
   guarded by `pqc_verify_negative_tests: true`):
   a. Under hybrid profile (the default deployment): run
      `openssl s_client -groups X25519 -tls1_3 -connect <ep>` (classical
      client simulation) → MUST negotiate successfully (group X25519)
      — this is the non-disruption proof; assert success, record as
      `negative_tests.classical_client_under_hybrid: pass`.
   b. Under `pure_pqc` profile endpoints (when the pure profile role
      deployed pure-only groups): same probe MUST fail to negotiate (or
      produce an HRR/no-shared-cipher error) → record `warn`/`fail` per
      `pqc_verify_fail_on_classical`. If hybrid fallback still succeeds
      on an allegedly-pure endpoint, flag `misconfig` — pure profile
      leaking classical.
   c. SSH twin: `ssh -oKexAlgorithms=curve25519-sha256` probe — succeeds
      under hybrid-capable sshd, rejected under pure-mlkem pinning.
8. **Gate semantics:** after report generation, if any surface is
   `classical-only` or `contained`: `pqc_verify_fail_on_classical: true`
   → `ansible.builtin.fail` listing offending surfaces + remediations;
   default `false` → `debug` warning + they stay visible in the report.
   `unmeasured` never gates by itself; `pqc_verify_fail_on_unmeasured`
   (default false) opts into that. `pqc_strict` escalates `unmeasured` →
   gate regardless.
9. **Molecule matrix guidance** (in `molecule/shared/` + doc):
   a. Docker-image matrix per OS family with the openssl-3.5-vs-3.0
      simulation strategy spelled out: Ubuntu `ubuntu:24.04` (3.0 →
      provider/gap path) vs `ubuntu:26.04` or `debian:trixie` (3.5 →
      default-on path); EL `rockylinux:9`/`almalinux:10`; SLES
      `opensuse/leap:16`/`opensuse/tumbleweed`; each scenario sets
      `pqc_verify_*` to match the expected path.
   b. BSDs: Docker cannot run FreeBSD/NetBSD — document delegated-driver
      + Vagrant scenarios (`freebsd/FreeBSD-15.0-RELEASE`,
      `generic/freebsd14`, `generic/netbsd10`) and a `molecule
      `--platform` naming convention (`freebsd15`, `netbsd10`…) shared
      across role scenarios.
   c. Every role's `molecule.yml` must include `check` (check-mode run)
      and `idempotence` in the test sequence; `verify` step runs the
      shared testinfra suite +, where the role deployed a real listener,
      an actual `openssl s_client` assertion from the test container.
   d. Shared testinfra lib API: `assert_tls_group(host, port,
      expected="hybrid")`, `assert_ssh_kex(host, port)`, 
      `assert_pkg_floor(name, floor)`, `assert_report_schema(path)` —
      each returning structured pass/fail that `test_pqc_*.py` wraps.
10. **GitHub Actions skeleton** (in `docs/verification.md`): a matrix
    workflow YAML — `strategy.matrix.os` over the docker-capable images,
    services/setup for molecule-docker, `molecule test` per role,
    `verify.yml --check` smoke job, and a note that BSD jobs run
    self-hosted/Vagrant (not GH-hosted) — plus artifact upload of the
    `pqc-readiness` reports.
11. **AGENTS.md compliance:** read-only probes (`changed_when: false`,
    no host mutation except report dir writes); `--check` safe end-to-end
    (probes are the task; nothing to converge); all outputs under
    `pqc_verify_report_dir` (defaults honoring the canonical shared
    vars: `{{ pqc_controller_report_dir }}` — `reports/` — for the
    controller-side fleet merge and `{{ pqc_report_dir }}` —
    `/var/lib/pqc-reports` — host-side for the script); no secrets
    (probes never log private keys; ssh probes use dedicated
    `pqc_verify_ssh_*` connection opts); tag `verify` throughout;
    README documents every
    `pqc_verify_*` var and the classification precedence ordering.
    Toggles/dry-run/registration per shared-context rules 11–12: the
    role is a no-op when `pqc_enabled: false` or
    `pqc_verify_enabled: false`; honors `pqc_dry_run` (probes still run
    but reports go to a tmpdir — no persistent artifacts, matching the
    inventory role's dry-run semantics); and registers
    `pqc_verify_results.verify` (per-classification surface counts,
    gate outcomes, report paths) plus `pqc_verify_findings` so the
    consolidated report and `site.yml` (prompt 90) can harvest them.
12. **Cross-role consumption:** `verify` must consume
    `pqc_platform_facts`/`pqc_surfaces[]` when a platform role ran first
    (reusing its `negotiated_check_cmd` hints), but must also work
    standalone on an un-converted host (it then *is* the inventory of
    how classical the host still is). Never require a platform role as
    a hard dependency in `meta/main.yml` — document the soft contract.

## Acceptance criteria

- `ansible-lint`/`yamllint` clean; `playbooks/verify.yml --syntax-check`
  passes; full `--check` run produces a valid report with all surfaces
  probed or marked `unmeasured`.
- On a test TLS endpoint serving X25519MLKEM768: the report shows
  `classification: hybrid`, `nistQuantumSecurityLevel >= 128`, and the
  evidence string contains the negotiated-group line.
- On an OpenSSH ≥10 host: ssh surface reports `hybrid` via `ssh -v`
  parse; on a 9.6-era host: `hybrid` + `non_nist: true` (sntrup761) or
  `classical-only` as actually negotiated — never hardcoded.
- Negative test: with `pqc_verify_negative_tests: true`, an
  X25519-only s_client against a hybrid endpoint is asserted to succeed;
  against a pure-MLKEM endpoint it is asserted to fail; a pure endpoint
  that still negotiates X25519 produces a `misconfig` flag.
- Gate: seeding a `classical-only` surface with
  `pqc_verify_fail_on_classical: true` makes the play fail naming that
  surface; with `false` the play succeeds and the report/warning carry it.
- `scripts/pqc-report.sh` runs under `sh` on a stock FreeBSD 15 and
  NetBSD 10 install (no Ansible, no bash) and emits schema-identical JSON;
  `shellcheck`-clean modulo documented POSIX exceptions.
- `pqc-readiness` JSON validates against the documented schema (ship a
  `docs/verification.md` schema table or JSON-schema file).
- Shared testinfra files are importable unchanged by at least the
  platform role molecule scenarios (`from pqc_assert import ...` or
  documented conftest include pattern).
- `docs/verification.md` contains: probe-command reference table matching
  digest §8, classification definitions incl. `non_nist` sntrup761
  nuance, report schema, gate-var table, molecule matrix incl. BSD
  caveat, and the GH Actions YAML skeleton.

## Out of scope

- Remediation — verify never configures; it only measures, classifies,
  reports, and optionally gates.
- Continuous monitoring/daemonizing — this is run-on-demand
  (Ansible/cron/job); a Prometheus exporter or agent is future work
  (mention as such, once).
- Full CBOM/cdxgen generation — we borrow `nistQuantumSecurityLevel`
  field semantics only; a real CycloneDX CBOM export is a follow-up.
- Packet-capture/eavesdropping verification; probes are ordinary
  clients.
- FIPS-140-3 validation status beyond a report field.
- GUI/dashboard rendering of reports.
