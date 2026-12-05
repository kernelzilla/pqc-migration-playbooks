---
name: 80-containment
order: 80
depends_on: [00-shared-context]
delivers: [roles/contain/, playbooks/contain.yml, scripts/detect-weak-crypto.sh, docs/containment.md]
---
# Containment of non-upgradable cryptography

## Objective

Build the containment capability for the `fluxcapacitor.pqc` collection —
NSA "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956) **step
6**: *isolate non-upgradable systems and deploy live detection of weak
cryptography*. An Ansible role that consumes findings from the other
roles, produces a documented exception record per unfixable service,
applies network-segmentation controls that shrink the exposure of
non-PQ listeners, schedules recurring weak-crypto detection
(testssl.sh / nmap) into a report directory, logs TLS 1.2 + CNSA 1.0
exceptions against a defined floor, and ships a SIEM hook stub.

## Context and facts

Read `docs/pqc-research-digest.md` fully before writing anything; treat it
as the fact baseline. Follow every rule in `AGENTS.md` (detect before
configure, idempotent, skip-with-warning, `pqc_` variable prefix, tags
`contain`, `inventory`, `verify`).

Key facts you must get right:

- **Step 6 exists because step 5 leaves residue**: some systems cannot be
  upgraded in place (EOL OS, vendor firmware, abandoned daemons). The
  policy response is **document + segment + monitor**, not "fix later
  silently." Binding dates that belong in exception records: equipment
  that can't support CNSA 2.0 must be **phased out by Dec 31, 2030**;
  CNSA 2.0 is mandated for all protocol use **Dec 31, 2031**; NIST IR
  8547 deprecates all quantum-vulnerable public-key algorithms after
  2030 and disallows them after 2035. Every exception record must carry
  a path forward against those dates.
- **NSA step 2 fallback**: where TLS 1.3 / RFC 10024 is impossible,
  **CNSA 1.0 is the sanctioned exception floor**: ECDHE-P384,
  ECDSA-P384 or RSA-3072 signatures, AES-256-GCM, SHA-384 — i.e.
  384-bit NIST minimum everywhere, never P-256/EdDSA-only. TLS 1.2
  listeners meeting that floor are logged as *conditional exceptions*;
  TLS 1.2 below the floor is a *violation* finding. Same floor applies
  to SSH (`ecdh-sha2-nistp384` KEX, `ecdsa-sha2-nistp384` keys —
  upstream `ssh-keygen` now defaults to ECDSA NIST P-384:
  https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8).
- **Detection tooling**: `testssl.sh` ≥3.2 detects PQ KEMs and ML-DSA,
  and ≥3.2.3 flags missing KEMs — JSON output (`--jsonfile`) is the
  machine-readable feed. `nmap ssh2-enum-algos` sweeps SSH KEX lists to
  find listeners lacking `mlkem768x25519-sha256`/
  `sntrup761x25519-sha512`. Both run as **periodic scheduled tasks**
  (cron/systemd timer) emitting timestamped reports into
  `pqc_contain_report_dir`.
- **Canonical containment examples** (from the digest — reuse them):
  NetBSD base `racoon` (abandoned IKEv1, dead upstream since 2014 —
  containment/replacement only); DNSSEC validators (no PQ-capable
  BIND/Unbound/Knot — big PQ sigs force TCP fallback per RFC 9715);
  Kerberos PKINIT (no PQ method for DH/RSA); GnuTLS on Debian/Ubuntu
  (no leancrypto in archive → no usable PQC there); `.deb`/apt signing
  (no PQ path). These are the kinds of entries the role must be able to
  render.
- **Segmentation is compensation, not cure**: firewall-scoping tasks
  restrict which sources can reach a non-PQ listener; docs must say so
  explicitly and point at the phase-out dates.
- SIEM/monitoring integration is a **stub**: emit findings as JSON lines
  + syslog `local4`/`security` facility writes + a documented webhook
  template — no vendor-specific implementation.

## Deliverables

1. `roles/contain/` — complete role per `AGENTS.md` conventions
   (`meta/main.yml`, `defaults/main.yml`, `tasks/` split into
   `inventory-consume.yml`, `exceptions.yml`, `segment.yml`,
   `detect-schedule.yml`, `siem-stub.yml`, `rollback.yml`, `templates/`
   for exception records and timer units, `molecule/` scenario, README
   with `## Rollback`).
2. `playbooks/contain.yml` — applies `roles/contain`, tagged `contain`,
   honors `pqc_strict`.
3. `scripts/detect-weak-crypto.sh` — standalone scanner wrapper (see
   below).
4. `docs/containment.md` — operator documentation (see below).

## Requirements

1. `roles/contain/tasks/inventory-consume.yml` accepts findings from
   other roles via a normalized list `pqc_contain_findings` (each entry:
   `{product, service, port, algorithm, reason_unfixable, criticality,
   owner}`) AND auto-discovers obvious cases when the list is empty:
   running `racoon` on NetBSD, SSH listeners whose `sshd -T`/`nmap`
   sweep shows no PQ KEX, TLS listeners failing the detection script's
   floor check.
2. `roles/contain/tasks/exceptions.yml` renders one **exception record
   file per unfixable service** into `pqc_contain_report_dir/exceptions/`
   (JSON + human-readable markdown from
   `templates/exception-record.{json,md}.j2`), each containing exactly:
   product/service, affected algorithm(s), criticality, reason it can't
   be upgraded, compensating controls applied, **path forward** (upgrade
   target, vendor ticket, or decommission date aligned to
   Dec-31-2030/2031), and record date. Missing `path forward` → warning
   in output (fail only under `pqc_strict`).
3. `roles/contain/tasks/segment.yml` applies **explicit-opt-in**
   firewall scoping per exception (`pqc_contain_segment: true`, default
   false — off until an operator confirms): per finding, tasks render
   the host firewall's native mechanism (firewalld rich rules /
   `nftables` / `ufw` / pf on FreeBSD/NetBSD via `pf.conf` anchors)
   restricting the listener's source range to
   `pqc_contain_allowed_sources` CIDRs, with a named rule comment
   `pqc-contain:<service>` so rules are identifiable and removable by
   the rollback path. Rules are additive deny-by-default-narrowing
   ONLY — never flush or replace existing policies.
4. `scripts/detect-weak-crypto.sh` is a standalone bash wrapper that:
   runs `testssl.sh --jsonfile` (≥3.2, prefer ≥3.2.3; detects PQ
   KEMs/ML-DSA, flags missing KEMs) against a target list file or
   `host:port` args; runs `nmap --script ssh2-enum-algos` against SSH
   targets and parses for absence of `mlkem768x25519-sha256` and
   `sntrup761x25519-sha512`; evaluates each TLS target against the
   **CNSA-1.0 exception floor** (TLS 1.2 allowed only with
   ECDHE-P384/AES-256-GCM/SHA384 — anything weaker is a violation, TLS
   1.3 without a PQ/hybrid group is a warning, `X25519MLKEM768`+
   negotiated is a pass); writes timestamped JSON + summary text into
   `--out-dir` (default `./reports`); exits 0=pass, 1=findings,
   2=usage/environment error. Missing testssl.sh/nmap → per-check SKIP
   lines, not a hard fail.
5. `roles/contain/tasks/detect-schedule.yml` installs the script to
   `pqc_contain_script_path`, creates `pqc_contain_report_dir` (mode
   `0750`), writes a target list (`pqc_contain_targets` or auto-gathered
   listening ports), and installs a **periodic scheduled task** —
   systemd timer + cron fallback — running `detect-weak-crypto.sh` at
   `pqc_contain_scan_schedule` (default weekly, e.g. `OnCalendar=weekly`
   / `0 3 * * 0`), capturing stdout to the report dir.
6. `roles/contain/tasks/siem-stub.yml` drops
   `templates/siem-hook.j2` → an executable stub that tails the report
   dir, converts findings to newline-delimited JSON events (fields:
   `timestamp, host, service, check, severity, detail`), writes them to
   syslog facility `local4`/`security`, and optionally POSTs to
   `pqc_contain_siem_webhook` when set — clearly documented as an
   integration stub, never required for the role to succeed.
7. Exception-logging task: for every TLS target scanned, emit a
   structured log line classifying it as PASS / CONDITIONAL-EXCEPTION
   (TLS 1.2 + CNSA 1.0 floor met) / VIOLATION (below floor), so the
   distinction NSA draws in step 2 is visible in the reports.
8. All scheduled/scanning tasks are read-only on target systems except
   their own report files; the segmentation tasks are the only
   system-state changes and are off by default; everything supports
   `--check`/`--diff`. The role is a no-op when `pqc_enabled` or
   `pqc_contain_enabled` is `false`, honors `pqc_dry_run` (report-only,
   no scheduled-task or firewall changes), and registers
   `pqc_verify_results.contain` (exception / conditional-exception /
   violation counts) per shared-context rule 12.
9. `docs/containment.md` covers: NSA step 6 rationale and the
   document→segment→monitor model; the exception-record schema and a
   worked example (NetBSD `racoon`); the TLS 1.2 + CNSA 1.0 floor
   (P-384/AES-256-GCM/SHA384) and how CONDITIONAL-EXCEPTION vs VIOLATION
   is decided; scan schedule/report retention; how to wire the SIEM
   stub to a real pipeline; segmentation caveats ("compensation, not
   cure") and the 2030/2031/2035 dates that govern each path forward;
   and the digest's canonical uncontainable-but-documentable cases
   (DNSSEC, PKINIT, deb signing, GnuTLS-on-Debian).
10. `playbooks/contain.yml` honors `--check`/`--diff`, exposes
    `pqc_contain_findings` passthrough from prior playbooks
    (`vars_files`/extra-vars), tags `contain`, `inventory`, `verify`,
    and ends with a summary task printing counts of exceptions,
    conditional exceptions, and violations.
11. Molecule scenario `roles/contain/molecule/` asserts: exception
    records render with all required fields when fed a fixture finding;
    `detect-weak-crypto.sh --help` works and a run against a fixture
    `host:port` (or no targets) produces a report dir entry and correct
    exit code; the systemd timer/cron artifact is created; no firewall
    rules appear when `pqc_contain_segment` is left at default `false`.

## Acceptance criteria

- `yamllint`/`ansible-lint` clean on `roles/contain/` and
  `playbooks/contain.yml`.
- Running `scripts/detect-weak-crypto.sh example.test:443
  --out-dir /tmp/r` creates `/tmp/r/<timestamp>-*.json` plus a summary
  file and exits 0/1/2 per its contract; with neither testssl.sh nor
  nmap installed it prints SKIP lines and still exits 0 on an empty
  target list.
- A fixture finding `{product: racoon, service: isakmp, port: 500/udp,
  algorithm: IKEv1-DH, criticality: high, path forward: replace with
  strongSwan 6.x before 2030-12-31}` produces both `exceptions/
  racoon.json` and `racoon.md` containing every required field.
- `playbooks/contain.yml --check` with default vars makes **no**
  firewall changes and still writes the exception/report scaffolding
  (or reports it would in check mode).
- The summary task output distinguishes counts for EXCEPTION /
  CONDITIONAL-EXCEPTION / VIOLATION correctly against a three-entry
  fixture (one of each).
- Docs state the 2030-12-31 phase-out, 2031-12-31 mandate, and 2035
  disallowance dates and label segmentation as compensation, not cure.
- No `shell`/`command` where a module exists; no secrets; report dir and
  exceptions are `0640`/`0750` root-or-role-owned as configured.

## Out of scope

- Actually remediating weak crypto (that's the TLS/SSH/VPN/PKI roles'
  job — this role only documents, segments, and monitors).
- Vendor-specific SIEM/SOAR implementations, ticketing-system API
  integration, or automated blocking beyond host firewall scoping.
- Agent-based continuous packet inspection / NIDS deployment.
- CBOM/SBOM generation itself (cdxgen is an inventory-role concern);
  this role consumes its findings if provided.
- Physical/console isolation procedures and hardware replacement
  scheduling beyond the `path forward` field.
