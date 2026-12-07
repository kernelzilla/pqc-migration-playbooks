# HTML conversion reports (`pqc_html_report` callback)

Every `ansible-playbook` run in this repo writes one **self-contained
HTML report per host** at playbook end — no extra step required.

```
/tmp/pqc-report-<host>-<playbook>-<UTC %Y%m%dT%H%M%SZ>.html
```

e.g. `pqc-report-web1-site-20261207T041500Z.html`. The file has no
external references (no CDN, fonts, or links) — it is safe to copy or
open anywhere.

## How it works

`callback_plugins/pqc_html_report.py` is an `aggregate` callback plugin,
enabled for every run via `callbacks_enabled` in `ansible.cfg`. It
harvests `ansible_facts` from task results — everything the roles
register via `set_fact` (`pqc_verify_results`, `pqc_<domain>_findings`,
`pqc_<domain>_capable`, `pqc_profile`, `pqc_cnsa2_ready`, …) plus curated
OS facts — and renders `callback_plugins/templates/pqc_report.html.j2`
with Jinja2.

The report covers whatever the run covered: `site.yml` produces all ten
domains (preflight → contain + report); a standalone `ssh.yml` run shows
the ssh domain plus inventory/preflight facts present in that run and
marks the rest `not_present`.

## Contents

- Run stats (ok/changed/failed/skipped/…), mode (`apply`/`dry_run`),
  profile (`hybrid`/`pure`/`cnsa2`), and the CNSA 2.0 readiness flag.
- Host system facts and controller role availability.
- Per-domain cards: status, capability chips, domain metrics
  (effective KEX, negotiated TLS groups, CA algorithm, exception
  counts…), and expandable findings.
- Task failures, verbatim.
- A glossary of PQC terms; terms appear as dotted-underline tooltips
  throughout the report.

## Configuration

| Setting | Where | Default |
| --- | --- | --- |
| Output directory | `[callback_pqc_html_report] directory` in `ansible.cfg`, or env `PQC_HTML_REPORT_DIR` | `/tmp` |
| Enable/disable | `[defaults] callbacks_enabled` (remove `pqc_html_report`), or `ANSIBLE_CALLBACKS_ENABLED` | enabled |

Report generation is wrapped so a rendering failure warns instead of
breaking the playbook run.

## Testing

`tests/unit/test_pqc_html_report.py` exercises the plugin with stubbed
task results — per-host file naming, sanitization, failure capture,
self-containment, and unique filenames. Run:

```sh
.venv/bin/python -m pytest tests/unit/test_pqc_html_report.py -v
```
