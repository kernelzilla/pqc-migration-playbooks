---
name: 90-collection-packaging
order: 90
depends_on: [00-shared-context, 10-inventory, 20-tls, 30-ssh, 40-vpn, 50-pki, 60-rhel-family, 61-ubuntu-debian, 62-suse, 63-freebsd, 64-netbsd, 70-verification, 80-containment]
delivers: [collections/ansible_collections/fluxcapacitor/pqc/, playbooks/site.yml, inventory/localhost, ansible.cfg, .github/workflows/, CONTRIBUTING.md]
---
# Phase 9 — Collection packaging and site orchestration

## Objective

Generate the **final packaging layer** that turns the roles and playbooks
produced by prompts 10–80 into a distributable, CI-tested whole: the
`fluxcapacitor.pqc` Ansible collection scaffold, a `site.yml` master playbook
that orchestrates the complete conversion pipeline with batch-safety
controls, a localhost example inventory, an `ansible.cfg` template, a GitHub
Actions CI skeleton, and `CONTRIBUTING.md`.

This prompt runs **last**. It assumes all roles from prompts 10–80 exist with
the canonical interfaces defined in `00-shared-context.md` (`pqc_*` variables,
standard tags, `pqc_verify_results` registration, per-role `molecule/`
scenarios and Rollback docs). Where a referenced role does not yet exist,
`site.yml` must tolerate it gracefully (conditional `import_role` guarded by
a stat check or `when` on a declared list) so the scaffolding is mergeable
ahead of — or behind — full role completion.

Before writing any code: read `docs/pqc-research-digest.md` and `AGENTS.md`
in full, and apply every rule in the prepended `00-shared-context.md`.

## Context and facts

- Collection conventions (AGENTS.md): namespace/name `fluxcapacitor.pqc`,
  generated under `collections/ansible_collections/fluxcapacitor/pqc/`;
  every role ships `meta/main.yml`, `defaults/main.yml`, `molecule/`, and a
  README Rollback section; variable prefix `pqc_`; tag set `inventory`,
  `tls`, `ssh`, `vpn`, `pki`, `policy`, `verify`, `contain`, `pure_pqc`.
- Dev-environment blueprint is `environment.yaml`: ansible-core ≥2.16,
  molecule + molecule-plugins[docker], ansible-lint, yamllint, testinfra;
  the canonical smoke command is
  `ansible-playbook -i inventory/localhost playbooks/site.yml --check --diff`.
- Pipeline order (README conversion scope + NSA CSA ordering): **inventory →
  platform policy → tls → ssh → vpn → pki → verify → containment report**.
  Policy precedes domains because crypto-policies (RHEL/SLES) and OpenSSL
  defaults precondition the domain roles. SSH is deliberately its own
  small-batch play with serial default 1 (never strand the operator).
- Safety controls required by AGENTS.md rules 1, 3, 4: `serial`/`batch`
  limits, `max_fail_percentage` default 0, preflight assertions,
  detect-before-configure with skip-not-fail unless `pqc_strict`, `--check`
  support, staged SSH handling owned by the `ssh` role (the orchestrator only
  constrains batch size and ordering).
- Orchestration must remain useful for a single host: `inventory/localhost`
  targets `localhost` (local connection) so
  `ansible-playbook -i inventory/localhost playbooks/site.yml --check --diff`
  is the documented first-run experience.
- CI reality: molecule on FreeBSD/NetBSD has no Docker driver — the CI matrix
  uses container images for Linux distros and documents that BSD coverage is
  lint/check-mode + manual VM testing (state this honestly in CONTRIBUTING).
- `ansible-test sanity` must run inside the collection directory
  (`collections/ansible_collections/fluxcapacitor/pqc`) per AGENTS.md.

## Deliverables

1. **`collections/ansible_collections/fluxcapacitor/pqc/`** — collection
   scaffold:
   - `galaxy.yml` — `namespace: fluxcapacitor`, `name: pqc`, semver
     `version`, `authors`, `readme: README.md`, `license`, `description`,
     `tags: [security, pqc, postquantum, crypto, tls, ssh, vpn]`,
     `repository`/`issues`/`documentation` URLs, and `build_ignore` for
     `.github`, `tests`, `*.retry`, `.molecule`.
   - `meta/runtime.yml` — `requires_ansible: ">=2.16"`.
   - `plugins/` — `plugins/module_utils/pqc_common.py` (shared helpers:
     version-floor comparisons, algorithm classification table mirroring the
     inventory schema, `pqc_verify_results` merge helper) and
     `plugins/filter/pqc_filters.py` (e.g. `classify_algorithm`,
     `is_pqc_capable` for use across roles); `plugins/README.md` documenting
     the interfaces.
   - `roles/` — symlinks or vendored copies of `inventory`, `tls`, `ssh`,
     `vpn`, `pki`, `platform_rhel`, `platform_debian`, `platform_suse`,
     `platform_freebsd`, `platform_netbsd`, `verify`, `contain` (the
     orchestration must reference whichever layout prompt-10..80 actually
     produced; if roles live at top-level `roles/`, keep them there and have
     the collection's `roles/` hold thin wrapper/meta stubs — document the
     chosen layout in the collection README and keep it consistent).
   - `docs/` — `docs/architecture.md` (pipeline diagram + role map) and
     `docs/profiles.md` (hybrid vs `pure` vs `cnsa2` semantics per shared
     context; CNSA 2.0 end-state = pure ML-KEM-1024/ML-DSA-87, deadlines
     2027/2030/2031, NIST IR 8547 deprecate-2030/disallow-2035).
   - `README.md` — collection overview fragment: what it does, support
     matrix pointer, install via `ansible-galaxy collection build`/`install`,
     links to role READMEs.
   - `CHANGELOG.rst` stub, `LICENSE` pointer, `.gitignore` additions if
     needed (note: repo `.gitignore` already covers molecule/vault).
2. **`playbooks/site.yml`** — the master orchestration playbook (structure
   detailed in Requirements).
3. **`inventory/localhost`** — example inventory: `localhost` on
   `ansible_connection=local`, plus a commented sample group showing
   `pqc_*` var scoping per host/group and a mixed-OS `[targets]` example.
4. **`ansible.cfg`** — repo-root template: `inventory=inventory/localhost`,
   `collections_path=./collections:~/.ansible/collections`,
   `roles_path=./roles:./collections/ansible_collections/fluxcapacitor/pqc/roles:~/.ansible/roles`,
   `forks=10`, `stdout_callback`/`callbacks_enabled` sane defaults,
   `display_skipped_hosts=no`, `retry_files_enabled=no`, `diff=True`,
   `interpreter_python=auto_silent`, `fact_caching` off by default with a
   commented jsonfile example, and a note that local overrides go in
   `ansible.cfg.local` (gitignored).
5. **`.github/workflows/`** — CI skeleton:
   - `lint.yml` — yamllint + ansible-lint on push/PR (pip cache, pin
     `ansible-core>=2.16`).
   - `sanity.yml` — `ansible-test sanity --requirements` inside the
     collection dir.
   - `molecule.yml` — matrix over Linux containers (ubuntu2404, ubuntu2604,
     debian12, debian13, rockylinux9, rockylinux10, opensuse/leap) running
     `molecule test` per role that has a scenario; `continue-on-error` per
     matrix leg allowed only via explicit `experimental: true` flag.
   - `smoke.yml` — `ansible-playbook -i inventory/localhost
     playbooks/site.yml --check --diff` in a container with ansible-core
     installed (check-mode smoke gate).
6. **`CONTRIBUTING.md`** — repo-root contributor guide: dev setup per
   `environment.yaml` (`.venv`, molecule docker plugin), prompt-set build
   order pointer (`prompts/pqc-migrate/README.md`), code conventions recap
   (pqc_ prefix, tags, hybrid-default, staged SSH, rollback handlers,
   skip-not-fail/`pqc_strict`, no secrets), how to add a new OS release to
   the support matrix, required checks before PR (yamllint, ansible-lint,
   molecule, sanity, site.yml check-mode), and commit/PR hygiene.

## Requirements

1. **`site.yml` pipeline order** must be exactly: `preflight` → `inventory`
   → `policy` (platform roles 60–64, dispatched on `ansible_distribution`/
   `ansible_os_family`) → `tls` → `ssh` → `vpn` → `pki` → `verify` →
   `contain` (containment + consolidated report). Express as separate plays
   per phase so `serial:` can differ per phase.
2. **Preflight play** (targets `all`, no `serial` restriction — full
   parallelism, `gather_facts: true`):
   assert ansible-core ≥ 2.16 on controller (via `ansible_version` where
   exposed or a documented expectation), assert each host's
   `ansible_distribution`+major version is inside the support matrix
   (fail-fast with a clear message naming the unsupported host and pointing
   at `docs/pqc-research-digest.md` §6), assert `become` privilege where
   required, assert `pqc_profile` ∈ {hybrid, pure, cnsa2} and all
   `pqc_*_enabled` vars are booleans, and emit a `pqc_dry_run`/check-mode
   notice when active.
3. **Batch controls.** Domain plays use
   `serial: "{{ pqc_batch_size | default('30%') }}"` and
   `max_fail_percentage: "{{ pqc_max_fail_percentage | default(0) }}"`; the
   SSH play uses `serial: "{{ pqc_ssh_batch_size | default(1) }}"` — both
   overridable, both documented. The verify and contain plays may run full
   parallelism.
4. **`--tags` scoping.** Every play/role inclusion carries the standard tag
   set so `--tags ssh` runs only the SSH phase (plus preflight, tagged
   `always`) and `--skip-tags vpn,pki` works. `pure_pqc`-tagged content
   must additionally carry the `never` tag — Ansible tags do *not*
   exclude tasks on a default (untagged) run, so opt-in-only content
   requires `tags: [pure_pqc, never]` (and/or a
   `when: pqc_profile != 'hybrid'` guard) so it only reaches hosts when
   the operator selects a non-hybrid profile or explicitly tags it in.
5. **Domain enable switches.** Each phase's role inclusion is wrapped in
   `when:` on `pqc_enabled` and the corresponding `pqc_<domain>_enabled`
   (and `pqc_policy_enabled` selects among the platform roles by OS). These
   are orchestrator-level gates — they hold even where an individual role
   doesn't consume the variable itself — and must not shadow a role's own
   toggle where one exists (document the precedence: role-level switch wins,
   orchestrator switch defaults it). A disabled phase registers
   `pqc_verify_results.<domain>.status: skipped`.
6. **`pqc_dry_run`.** When true, the playbook propagates `pqc_dry_run` to
   every role as a variable/role arg — `ansible_check_mode` is read-only
   and cannot be set from inside a playbook, so each role must treat
   `pqc_dry_run` *or* `ansible_check_mode` as detect/report mode — and
   zero changes are made; the final report still emits and is marked
   `"mode": "dry_run"`.
7. **Consolidated conversion report.** The final play (tagged `verify`,
   `contain`, and `report`) merges per-domain state into a per-host JSON
   report `conversion-<hostname>-<timestamp>.json` written to
   `pqc_report_dir`, fetched to `pqc_controller_report_dir/conversion/`, and
   rendered as a markdown summary listing per domain: applied | skipped |
   failed | not_applicable, negotiated algorithms observed (e.g. TLS group
   `X25519MLKEM768`, SSH KEX `mlkem768x25519-sha256`, IKE KE
   `addke1=ml_kem_768`), open containment gaps, and CNSA-2.0/NIST-IR-8547
   posture (`cnsa2_ready: true|false` with rationale). Reuse the inventory
   `schema_version` pattern; document the report schema.
   - **Harvest both registration interfaces** (shared-context rule 12):
     primary source is `pqc_verify_results.<domain>`; secondary sources are
     the domain-scoped facts roles expose — `pqc_<domain>_findings`,
     `pqc_<domain>_capable`, `pqc_platform_facts`, `pqc_surfaces[]`,
     `pqc_status`. Normalize them into the report's per-domain blocks; a
     domain with neither interface is `not_present`.
   - Domain roles keep writing their own per-domain reports to their own
     dirs (`pqc_verify_report_dir`, `pqc_contain_report_dir`, etc.); the
     consolidated report *aggregates*, it does not replace them — link each
     domain block to its detailed artifact path.
8. **Platform dispatch.** The `policy` play maps OS → role:
   `ansible_os_family == "RedHat"` (RHEL/AlmaLinux/Rocky/OracleLinux/CentOS
   Stream — key on os_family per prompt 60) → `platform_rhel`;
   `ansible_os_family == "Debian"` (Ubuntu/Debian) → `platform_debian`;
   `ansible_os_family == "Suse"` (SLES/Leap/Tumbleweed) → `platform_suse`;
   `ansible_distribution == "FreeBSD"` → `platform_freebsd`;
   `ansible_distribution == "NetBSD"` → `platform_netbsd`; unmatched →
   skip-with-warning unless `pqc_strict`.
   Platform prompts 60–62 share a `playbooks/platform.yml` entry point
   covering the Linux families (merge-not-overwrite across the three
   prompts); prompts 63–64 do **not** ship it — FreeBSD/NetBSD dispatch
   happens via `site.yml` only (`platform.yml` may optionally carry
   matching BSD blocks, but `site.yml` remains the authoritative
   umbrella orchestrator). Document both paths (standalone platform-only
   runs vs. the full pipeline) and keep the OS→role mapping identical
   between them.
9. **Graceful role absence.** Guard each `import_role`/`include_role` with a
   task-local check (`stat`/`lookup('first_found')` or a declared
   `pqc_roles_available` fact computed in preflight) so a missing role logs a
   warning and marks that domain `not_present` rather than crashing — unless
   `pqc_strict: true`.
10. **SSH safety is the role's job; orchestration's job is ordering.** The
    `site.yml` SSH play must not re-implement staging logic — it only
    serializes batches, keeps `pqc_ssh_batch_size` default 1, and runs after
    `tls` (so TLS rollback paths exist first) and before `vpn`.
11. **`inventory/localhost`** must actually run: `site.yml --check --diff`
    against it completes (all phases skipping gracefully on the controller's
    own OS or a matched OS with capability skips) — this is the
    `environment.yaml` smoke command and a hard gate.
12. **Collection metadata correctness.** `galaxy.yml` validates
    (`ansible-galaxy collection build` succeeds and produces a tarball);
    `meta/runtime.yml` pins `requires_ansible: ">=2.16"`; `build_ignore`
    excludes CI/dev dirs so the tarball stays clean.
13. **Plugin interfaces.** `module_utils/pqc_common.py` exposes at minimum:
    `version_at_least(current, floor)`, `classify_algorithm(name) ->
    pqc_native|hybrid_capable|classical_only|quantum_vulnerable|
    symmetric_safe|unknown` (the same enum as the inventory role's
    `classification` field, so plugin output stays schema-compatible),
    `merge_verify_result(results, domain, payload)`, and
    `harvest_domain_state(hostvars)` — the normalizer behind requirement 7
    that folds `pqc_verify_results`, `pqc_<domain>_findings`,
    `pqc_<domain>_capable`, `pqc_platform_facts`, and `pqc_surfaces[]` into
    the report's per-domain blocks. `filter/pqc_filters.py` wraps the same
    logic for Jinja use. Both carry docstrings citing the digest baseline and
    unit-testable pure logic (no ansible imports at module top level where
    avoidable).
14. **CI skeleton validity.** All workflow YAML is valid and referenced jobs
    match real commands: `yamllint .`, `ansible-lint`,
    `ansible-test sanity` (cwd = collection dir), `molecule test` (cwd = role
    dir). Matrix legs use `geerlingguy/docker-*-ansible` or equivalent
    ansible-enabled images; BSD legs are documented as excluded with a
    comment pointing at the manual-test section in CONTRIBUTING.
15. **`ansible.cfg` portability.** Works from repo root unmodified;
    `collections_path`/`roles_path` cover both top-level `roles/` and the
    collection tree; no absolute paths, no user-specific settings.
16. **`CONTRIBUTING.md` accuracy.** Setup commands must mirror
    `environment.yaml`; conventions must mirror `AGENTS.md` (not divergent
    re-statements); include the prompt-set regeneration note (prompts are
    the source of truth — update the prompt when changing an interface).
17. **Everything registers.** Any role/play the orchestrator adds
    (preflight, report) also writes into `pqc_verify_results` under its own
    key (`preflight`, `report`) — no silent passes.
18. **No secrets, no hardcoded hosts.** site.yml targets a configurable
    group (`pqc_target_group`, default `all`); inventory/localhost contains
    no credentials; vault usage is referenced by comment only.

## Acceptance criteria

1. `ansible-galaxy collection build` inside
   `collections/ansible_collections/fluxcapacitor/pqc/` succeeds.
2. `ansible-playbook -i inventory/localhost playbooks/site.yml --check
   --diff` runs to completion (green or skipped) — the environment.yaml
   smoke gate.
3. `--tags ssh` executes preflight + SSH phase only; `--skip-tags
   vpn,pki` skips those phases; `pqc_tls_enabled=false` skips TLS and the
   report shows `tls: skipped`.
4. With `pqc_dry_run=true`, a full run reports `"mode": "dry_run"` and makes
   zero changes.
5. On an unsupported distro the preflight play fails fast with a clear
   message (and with `pqc_strict=false` + `--tags inventory` the inventory
   phase alone still runs read-only).
6. The consolidated report JSON exists under
   `pqc_controller_report_dir/conversion/` after a non-dry run, validates,
   contains per-domain status + negotiated algorithms + `cnsa2_ready`, and
   merges real `pqc_verify_results` entries.
7. `yamllint`, `ansible-lint` clean; workflow files parse
   (`python3 -c "import yaml,sys; [yaml.safe_load(open(f)) for f in
   sys.argv[1:]]" .github/workflows/*.yml`).
8. Missing role dir → warning + `not_present` in report, not a crash;
   `pqc_strict=true` → explicit fail.
9. `CONTRIBUTING.md` instructions reproduce the documented checks on a fresh
   clone (setup → lint → molecule → smoke).

## Out of scope

- Publishing the collection to Ansible Galaxy or Automation Hub (build must
  work; publishing credentials/process are external).
- Full BSD CI — FreeBSD/NetBSD remain manual/VM-tested per CONTRIBUTING
  (documented honestly; no fake green CI).
- Execution environments (EE) / ansible-navigator images — may be noted as
  roadmap in CONTRIBUTING.
- Web dashboards, AWX/Tower templates, or fleet scheduling — site.yml +
  `--tags`/serial is the orchestration surface.
- Implementing any domain logic — this prompt only wires roles produced by
  prompts 10–80.
