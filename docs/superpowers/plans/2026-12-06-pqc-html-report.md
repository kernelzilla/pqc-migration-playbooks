# PQC HTML Report Callback — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development (unavailable this session — executing inline per executing-plans semantics). Steps use checkbox syntax.

**Goal:** After every `ansible-playbook` run in this repo, emit one self-contained HTML report per host to `/tmp/pqc-report-<host>-<playbook>-<UTCts>.html` — informative (domain status, findings, capabilities, run stats) with tooltips explaining PQC concepts.

**Architecture:** Aggregate callback plugin `pqc_html_report` harvests `ansible_facts` (`pqc_*` + curated OS facts) from every ok task result, plus failures; on `v2_playbook_on_stats` it assembles per-host domain blocks (same merge as site.yml's `pqc_domain_blocks` harvest) and renders a Jinja2 template with fully inline CSS+JS. Enabled via `callbacks_enabled` in ansible.cfg; errors degrade to `display.warning`, never break runs.

**Tech Stack:** ansible-core 2.21/2.22 callback API (`result.host`, `result.task_name`, `result.result`, `stats.processed/summarize`), Jinja2 (ansible dep), pytest.

**Decisions (user-approved):** callback plugin mechanism (not role/wrapper); work directly on `main`.

## Global Constraints

- Self-contained single HTML file — zero external refs (no CDN/fonts/links).
- Filename `/tmp/pqc-report-<sanitized-host>-<playbook-stem>-<%Y%m%dT%H%M%SZ>.html`, collision → `-N` suffix. Dir configurable: ini `[callback_pqc_html_report] directory`, env `PQC_HTML_REPORT_DIR`.
- Never break a playbook run — all render/write errors → `self._display.warning`.
- Findings schemas differ per domain → generic key-value finding renderer; known terms get tooltips.
- New callback API only (`result.host`, `result.result`, `result.task_name`, `result.task.action`) — `_result`/`_host` removed in 2.23.
- Report fires in `--check` mode too (mode badge shows dry_run).

## Files

- Create `callback_plugins/pqc_html_report.py` — plugin class, fact harvesting, domain assembly, glossary dict, filename + render.
- Create `callback_plugins/templates/pqc_report.html.j2` — self-contained HTML/CSS/JS template.
- Create `tests/unit/test_pqc_html_report.py` — pytest, stub TaskResult/Stats objects.
- Modify `ansible.cfg` — `callback_plugins = ./callback_plugins`, append `pqc_html_report` to `callbacks_enabled`.
- Create `docs/html-report.md` — usage/options doc.

## Task 1: Unit test (RED)

- [ ] `tests/unit/test_pqc_html_report.py`: importlib-loads plugin by path; stubs `FakeHost/FakeResult/FakeStats`; `CallbackModule(options={'directory': str(tmp_path)})`. Asserts:
  - `test_report_written_per_host` — file exists, contains hostname, `<!DOCTYPE html`, a domain name.
  - `test_no_facts_still_writes` — host with no pqc facts still gets a report.
  - `test_filename_sanitized` — host `web:1/x` → safe `[A-Za-z0-9_.-]` filename.
  - `test_failures_listed` — `v2_runner_on_failed` result appears in HTML.
  - `test_self_contained` — no `src="http|href="http|<link|<script src` in output.
  - `test_unique_filename` — two stats calls same second → two distinct files.
- [ ] Run `pytest tests/unit/ -v` → FAIL (module missing).

## Task 2: Plugin + template (GREEN)

- [ ] `callback_plugins/pqc_html_report.py`:
  `CALLBACK_TYPE='aggregate'`, `CALLBACK_NAME='pqc_html_report'`, `CALLBACK_NEEDS_ENABLED=True`; DOCUMENTATION options: `directory` (ini `callback_pqc_html_report`/env `PQC_HTML_REPORT_DIR`, default `/tmp`, type path).
  - `v2_playbook_on_start` → playbook basename.
  - `v2_runner_on_ok` → merge `result.result['ansible_facts']`: `pqc_*` wholesale; curated OS keys (`distribution`, `distribution_version`, `os_family`, `kernel`, `architecture`, `service_mgr`, `selinux`, `virtualization_type`, `fqdn`, `hostname`, `date_time`, `python`, `default_ipv4`).
  - `v2_runner_on_failed` → append `{host, task, msg}`.
  - `v2_playbook_on_stats` → per host in `stats.processed`: build domain blocks `pqc_verify_results.<dom>` + `pqc_<dom>_findings`/`pqc_<dom>_capable` fallbacks (order: preflight, inventory, policy, tls, ssh, vpn, pki, verify, contain, report), mode from `context.CLIARGS['check']` (guarded) or preflight block; render; unique filename; write; `display.v()` the path.
- [ ] `callback_plugins/templates/pqc_report.html.j2`: CSS vars, status badges, domain cards, generic findings renderer, pure-CSS tooltips (`data-tip`), tiny JS for finding filters + collapsibles; glossary dict passed from plugin.
- [ ] `pytest tests/unit/ -v` → PASS.

## Task 3: Wiring + e2e

- [ ] `ansible.cfg`: `callback_plugins = ./callback_plugins`; `callbacks_enabled = timer, profile_tasks, pqc_html_report`.
- [ ] `docs/html-report.md`.
- [ ] `scripts/run-playbooks.sh` smoke run → `/tmp/pqc-report-localhost-site-*.html` exists, opens as valid HTML, shows real pqc domains/findings.
- [ ] `yamllint`/`ansible-lint` on touched files; `pytest tests/` green.

## Review Focus

- `ansible_facts` keys from `setup` are unprefixed (`distribution`, not `ansible_distribution`) — curated list must match.
- `result.result` may contain non-serializable/`_ansible_no_log` content → render with autoescape; never dump raw results.
- Standalone playbooks (ssh.yml alone) register fewer domains → report must render partial data gracefully.
- Callback exceptions must not kill runs (wrap everything).
- `/tmp` writable on controller — failure → warning, not crash.
