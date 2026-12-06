# fluxcapacitor.pqc — `contain` role

NSA step 6 of the PQC migration playbook: **document → segment →
monitor** the services that cannot yet be migrated. For each
unfixable service this role:

1. Renders an **exception record** (JSON + Markdown) carrying the
   product, service/port, affected algorithms, criticality, reason it
   cannot be upgraded, compensating controls, and a **path forward**
   aligned to the governing dates:
   - **2030-12-31** — CNSA 2.0 phase-out for equipment that can't comply
   - **2031-12-31** — CNSA 2.0 mandated for all protocol use
   - **2035** — NIST IR 8547 disallowance of quantum-vulnerable public key
2. Optionally applies **opt-in firewall segmentation**
   (`pqc_contain_segment: true`) — additive rules only, tagged
   `pqc-contain:<service>` for rollback. Segmentation is
   **compensation, not cure**: it narrows exposure but never removes
   the phase-out obligation.
3. Installs `detect-weak-crypto.sh` + a systemd timer (or cron on
   non-systemd/BSD) for **scheduled weak-crypto scanning**.
4. Drops a **SIEM stub** (`pqc-siem-hook.sh`) that tails reports and
   emits NDJSON events to syslog `local4`/`security` and optionally a
   webhook.

## Classification vocabulary

| class | meaning |
|---|---|
| `EXCEPTION` | documented exception with path forward |
| `CONDITIONAL-EXCEPTION` | TLS 1.2-only service meeting the CNSA-1.0 floor (ECDHE-P384, AES-256-GCM, SHA-384) |
| `VIOLATION` | below-floor crypto or missing path forward under `pqc_strict` |

## Variables

| variable | default | purpose |
|---|---|---|
| `pqc_contain_findings` | `[]` | normalized finding list `{product, service, port, algorithm, reason_unfixable, criticality, owner, path_forward, classification}` |
| `pqc_contain_segment` | `false` | opt-in firewall segmentation — **never on by default** |
| `pqc_contain_allowed_sources` | `[10.0.0.0/8]` | CIDRs allowed to reach contained listeners |
| `pqc_contain_targets` | `[]` | `host:port` scan targets; empty → auto-gather listeners |
| `pqc_contain_scan_schedule` | `weekly` | systemd `OnCalendar` / cron cadence |
| `pqc_contain_siem_webhook` | `""` | optional POST target for the SIEM stub |
| `pqc_contain_report_dir` | `/var/lib/pqc-reports/containment` | output root |
| `pqc_strict` | `false` | fail (rather than warn) on missing `path_forward` |

Registers `pqc_verify_results.contain` with exception/conditional/
violation counts + finding list (shared-context rule 12).

## Rollback

`include_tasks: rollback.yml` (handler `Rollback contain`) removes the
timer/cron, the installed script, the SIEM stub, and any
`pqc-contain:*`-tagged nftables/pf rules. **Exception records are
retained by design** — they are audit documents, not state.

## Testing

`molecule/default` converges with staged findings, asserts exception
records render, and exercises `--check`. See `docs/containment.md`.
