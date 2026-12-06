# fluxcapacitor.pqc — `inventory` role

Read-only cryptographic inventory implementing **action 1 of NSA CSA
PP-26-4956** ("Immediate Actions to Push Toward Post-Quantum", Dec 2026):
enumerate every place a host uses cryptography — TLS, IPsec, SSH, PKI,
code signing, Wi-Fi, identity — record algorithms in use, and flag
**long-lived, mission-critical, internet-facing** assets first.

This is the first phase of the conversion pipeline. It is **strictly
read-only**: nothing on the target changes except report artifacts under
`pqc_inventory_dir` (default `/var/lib/pqc-inventory`).

## Requirements

- ansible-core >= 2.16.
- `openssl` CLI on targets for TLS/PKI probes (skips with a warning when
  absent unless `pqc_strict: true`).
- No Python beyond the Ansible requirement; no services restarted.

## Role variables

| Variable | Default | Meaning |
|---|---|---|
| `pqc_enabled` | `true` | Master conversion switch |
| `pqc_inventory_enabled` | `true` | Domain switch |
| `pqc_strict` | `false` | Fail (not skip) on missing core tools |
| `pqc_dry_run` | `false` | Collect facts, write reports to tmpdir only |
| `pqc_inventory_dir` | `/var/lib/pqc-inventory` | Per-host report dir |
| `pqc_controller_report_dir` | `reports/` | Controller fetch dir |
| `pqc_inventory_tls_ports` | `443,853,8443,993,995,465` | Ports probed with `openssl s_client` |
| `pqc_inventory_cert_paths` | `[]` | Extra cert dirs beyond OS trust stores |
| `pqc_inventory_cert_scan_limit` | `200` | Per-path cert scan cap |
| `pqc_inventory_critical_services` | `[]` | Regex patterns marking findings mission-critical |
| `pqc_inventory_report_mode` | `0640` | Report file mode |
| `pqc_inventory_hosts` | `all` | Playbook host group |

## Report schema (v1.0)

Each run writes `inventory-<hostname>-<epoch>.json` and `.md` under
`pqc_inventory_dir`. JSON top level:

```json
{
  "schema_version": "1.0",
  "host": "...",
  "os": {"distribution": "...", "distribution_version": "...",
         "distribution_major_version": "...", "os_family": "...",
         "kernel": "...", "fips_enabled": false},
  "generated_at": "...",
  "context": {...},
  "findings": [
    {"domain": "tls|ssh|ipsec|pki|code_signing|wifi|identity|diskenc|package|hazard",
     "component": "...", "version": "...",
     "status": "detected|not_detected|probe_failed",
     "classification": "pqc_native|hybrid_capable|classical_only|quantum_vulnerable|symmetric_safe|unknown",
     "rationale": "...",
     "flags": {"internet_facing": false, "long_lived": false,
               "mission_critical": false},
     "priority": "critical|high|medium|low",
     "details": {...}}
  ],
  "summary": {"findings_count": 0, "by_classification": ..., "by_priority": ...}
}
```

Priority: `internet_facing + quantum_vulnerable` → `high`;
plus `long_lived` or `mission_critical` → `critical`.

Registered facts (shared-context rule 12):
`pqc_verify_results.inventory` = `{report_json, host, findings_count,
critical_count}`; `pqc_inventory_findings` (normalized findings);
`pqc_inventory_capable` (per-component capability booleans — always from
linked libraries/probes, never CLI-version inference alone).

## Example playbook

```yaml
- hosts: all
  roles:
    - role: fluxcapacitor.pqc.inventory
```

Or use `playbooks/inventory.yml`; fetch destination is
`pqc_controller_report_dir/inventory/`.

## Rollback

This role makes **no changes** to the target host. Rollback = delete
`pqc_inventory_dir` (`rm -rf /var/lib/pqc-inventory`) and any fetched
reports under `pqc_controller_report_dir/inventory/`. No services,
packages, or configs are ever touched — there is nothing to restore.

## Roadmap

CycloneDX CBOM export (cdxgen) is a noted follow-up; the JSON schema is
designed to be aggregateable into a fleet-wide CBOM.

## License

Apache-2.0
