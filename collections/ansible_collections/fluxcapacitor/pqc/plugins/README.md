# fluxcapacitor.pqc plugins

## `module_utils/pqc_common.py`

Pure-logic helpers (no ansible imports at top level — unit-testable):

- `version_at_least(current, floor)` — dotted-version comparison
  (`'3.5.0' >= '3.5'` → True).
- `classify_algorithm(name)` → one of `pqc_native | hybrid_capable |
  classical_only | quantum_vulnerable | symmetric_safe | unknown` —
  the same enum as the inventory role's `classification` field.
- `merge_verify_result(results, domain, payload)` — copy-merge into a
  `pqc_verify_results`-shaped dict.
- `harvest_domain_state(hostvars)` — folds `pqc_verify_results`,
  `pqc_<domain>_findings`, `pqc_<domain>_capable`,
  `pqc_platform_facts`, `pqc_surfaces[]`, `pqc_status` into normalized
  per-domain report blocks.

## `filter/pqc_filters.py`

Jinja filters wrapping the same logic:

```yaml
- debug: msg="{{ 'X25519MLKEM768' | fluxcapacitor.pqc.classify_algorithm }}"   # hybrid_capable
- assert: that: "'mlkem768x25519-sha256' | fluxcapacitor.pqc.is_pqc_capable"
```

Classification baseline: `docs/pqc-research-digest.md` §5. Standalone
Ed25519 classifies `quantum_vulnerable` per AGENTS.md rule 9; the
composite `ssh-mldsa44-ed25519` classifies `hybrid_capable`.
`sntrup761x25519` classifies `hybrid_capable` but callers should treat
it as non-NIST (the verify role sets `non_nist: true`).
