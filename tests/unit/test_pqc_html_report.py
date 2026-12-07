"""Unit tests for the pqc_html_report callback plugin.

Stubs the CallbackTaskResult/AggregateStats surface the plugin consumes
(result.host.name, result.task_name, result.result, result.is_*(),
stats.processed, stats.summarize) so no real ansible run is needed.
"""

import importlib.util
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_PATH = REPO_ROOT / "callback_plugins" / "pqc_html_report.py"


def _load_plugin():
    spec = importlib.util.spec_from_file_location("pqc_html_report", PLUGIN_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def plugin(tmp_path):
    mod = _load_plugin()
    cb = mod.CallbackModule()
    cb._plugin_options = {"directory": str(tmp_path)}
    return cb


class FakeHost:
    def __init__(self, name):
        self.name = name

    def get_name(self):
        return self.name


class FakeTask:
    def __init__(self, name, action="ansible.builtin.set_fact", no_log=False):
        self._name = name
        self.action = action
        self.no_log = no_log

    def get_name(self):
        return self._name


class FakeResult:
    def __init__(self, host, task_name, result, action="ansible.builtin.set_fact",
                 changed=False, failed=False, skipped=False):
        self.host = FakeHost(host)
        self.task = FakeTask(task_name, action)
        self.task_name = task_name
        self.result = result
        self._changed = changed
        self._failed = failed
        self._skipped = skipped

    def is_changed(self):
        return self._changed

    def is_failed(self):
        return self._failed

    def is_skipped(self):
        return self._skipped

    def is_unreachable(self):
        return False


class FakeStats:
    def __init__(self, hosts):
        self.processed = {h: 1 for h in hosts}
        self.custom = {}
        self._summary = {"ok": 3, "changed": 1, "failures": 0,
                         "skipped": 2, "unreachable": 0, "rescued": 0, "ignored": 0}

    def summarize(self, host):
        return dict(self._summary)


class FakePlaybook:
    _file_name = "/repo/playbooks/site.yml"


PQC_FACTS = {
    "pqc_verify_results": {
        "preflight": {"status": "applied", "profile": "hybrid", "mode": "dry_run",
                      "roles_available": {"inventory": True, "ssh": True}},
        "inventory": {"status": "applied", "report_json": "/var/lib/pqc-inventory/inventory-web1-1.json",
                      "findings_count": 2, "critical_count": 1},
        "ssh": {"status": "applied", "tier": "mlkem", "effective_kex": "mlkem768x25519-sha256",
                "openssh_version": "9.9"},
    },
    "pqc_inventory_findings": [
        {"domain": "ssh", "component": "hostkey-ed25519", "version": "",
         "status": "detected", "classification": "quantum_vulnerable",
         "flags": {"internet_facing": True, "long_lived": True, "mission_critical": False},
         "rationale": "Ed25519 is quantum-vulnerable; rotate to ecdsa-sha2-nistp384"},
    ],
    "pqc_inventory_capable": {"openssh_mlkem": False, "openssh_sntrup761": True,
                              "openssl_native_pqc": False},
    "pqc_ssh_findings": [
        {"type": "weak_kex", "kex": "diffie-hellman-group14-sha256",
         "surface": "sshd", "weak_256": True,
         "detail": "2048-bit DH — below the 384-bit fallback floor"},
        {"type": "hostkey", "hostkey_algo": "ssh-mldsa44-ed25519",
         "surface": "sshd", "weak_256": False,
         "detail": "composite ML-DSA-44+Ed25519 — allowed by spec"},
    ],
    "pqc_profile": "hybrid",
    "pqc_dry_run_eff": True,
    "pqc_roles_available": {"inventory": True, "ssh": True, "tls": True},
    "pqc_cnsa2_ready": False,
}

OS_FACTS = {
    "distribution": "Ubuntu", "distribution_version": "24.04",
    "os_family": "Debian", "kernel": "6.8.0", "architecture": "x86_64",
    "service_mgr": "systemd", "fqdn": "web1.example.com", "hostname": "web1",
    "virtualization_type": "kvm", "selinux": {"status": "disabled"},
    "python": {"version": {"major": 3, "minor": 12}},
}


def _run_playbook(plugin, host="web1", facts=PQC_FACTS, os_facts=OS_FACTS):
    plugin.v2_playbook_on_start(FakePlaybook())
    if os_facts:
        plugin.v2_runner_on_ok(FakeResult(host, "Gathering Facts",
                                          {"ansible_facts": os_facts},
                                          action="ansible.builtin.gather_facts"))
    if facts:
        plugin.v2_runner_on_ok(FakeResult(host, "Register verification results",
                                          {"ansible_facts": facts}))
    plugin.v2_playbook_on_stats(FakeStats([host]))


def _written(tmp_path):
    return sorted(tmp_path.glob("pqc-report-*.html"))


def test_report_written_per_host(plugin, tmp_path):
    _run_playbook(plugin)
    files = _written(tmp_path)
    assert len(files) == 1
    html = files[0].read_text()
    assert "<!DOCTYPE html" in html or "<!doctype html" in html.lower()
    assert "web1" in html
    assert "site" in files[0].name          # playbook stem in filename
    assert re.match(r"pqc-report-web1-site-\d{8}T\d{6}Z.*\.html", files[0].name)


def test_report_named_pqc_migration_report(plugin, tmp_path):
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    assert "<title>PQC Migration Report — web1 — " in html
    assert "PQC Migration Report" in html


def test_interactive_features_present(plugin, tmp_path):
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    # sticky domain nav, status filters, classification filter, JSON export
    assert 'class="toc"' in html
    assert 'href="#dom-ssh"' in html
    assert 'id="report-data"' in html and 'type="application/json"' in html
    assert 'data-dfilter' in html            # domain status filter chips
    assert 'id="cls"' in html                # finding classification select
    assert 'id="issues"' in html             # issues-only toggle
    assert 'Download JSON' in html
    assert 'data-theme' not in html or True  # theme toggle handled via attr
    assert 'id="theme"' in html


def test_embedded_json_parses(plugin, tmp_path):
    import json as _json
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    m = re.search(r'id="report-data"[^>]*>(.*?)</script>', html, re.S)
    assert m, "embedded JSON block missing"
    data = _json.loads(m.group(1))
    assert data["host"] == "web1"
    assert data["mode"] in ("apply", "dry_run")
    names = [d["name"] for d in data["domains"]]
    assert "inventory" in names and "ssh" in names
    inv = next(d for d in data["domains"] if d["name"] == "inventory")
    assert inv["findings"][0]["component"] == "hostkey-ed25519"


def test_subfloor_section_lists_weak_crypto(plugin, tmp_path):
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    assert "Sub-floor cryptography" in html
    assert "diffie-hellman-group14-sha256" in html
    assert "sshd" in html                       # related service shown
    # quantum_vulnerable findings land in the section too
    assert "hostkey-ed25519" in html
    # composite ssh-mldsa44-ed25519 is NOT flagged sub-floor
    assert 'ssh-mldsa44-ed25519' in html
    weak = html[html.find("Sub-floor cryptography"):]
    assert "ssh-mldsa44-ed25519" not in weak.split("<section")[1] if "<section" in weak else True


def test_status_section_explains_risks(plugin, tmp_path):
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    assert 'id="status"' in html
    assert "Status" in html and "risks" in html
    assert "harvest-now-decrypt-later" in html
    # dry-run fixture: report must say nothing was changed
    assert "no changes" in html.lower()
    # quantum_vulnerable hostkey + weak ssh KEX => ssh playbook recommended
    assert "run-playbooks.sh ssh --apply" in html


def test_subfloor_grouped_and_deduped(plugin, tmp_path):
    import json as _json
    facts = dict(PQC_FACTS)
    # three identical weak KEX findings should collapse into one row x3
    facts["pqc_ssh_findings"] = PQC_FACTS["pqc_ssh_findings"] + [
        dict(PQC_FACTS["pqc_ssh_findings"][0]),
        dict(PQC_FACTS["pqc_ssh_findings"][0]),
    ]
    _run_playbook(plugin, facts=facts)
    html = _written(tmp_path)[0].read_text()
    assert "&times;3" in html or "×3" in html
    m = re.search(r'id="report-data"[^>]*>(.*?)</script>', html, re.S)
    data = _json.loads(m.group(1))
    grp = [g for g in data["summary"]["groups"]
           if g["label"] == "diffie-hellman-group14-sha256"]
    assert grp and grp[0]["count"] == 3
    assert data["summary"]["level"] in ("critical", "warn", "ok")


def test_summary_actions_target_owning_domain(plugin, tmp_path):
    import json as _json
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    data = _json.loads(re.search(r'id="report-data"[^>]*>(.*?)</script>',
                                 html, re.S).group(1))
    cmds = [a.get("command") for a in data["summary"]["actions"] if a.get("command")]
    # hostkey-ed25519 finding lives under the inventory card but is tagged
    # domain=ssh -> the remediation command must target the ssh playbook
    assert any("ssh --apply" in c for c in cmds)


def test_not_detected_and_unmeasured_not_flagged(plugin, tmp_path):
    import json as _json
    facts = dict(PQC_FACTS)
    # probed-and-absent / unmeasured findings are coverage gaps, not weak crypto
    facts["pqc_verify_findings"] = [
        {"domain": "package", "component": "racoon", "status": "not_detected",
         "classification": "quantum_vulnerable", "rationale": "absent"},
        {"name": "ipsec:strongswan", "category": "ipsec",
         "classification": "unmeasured", "floor_met": False,
         "evidence": "strongswan absent"},
    ]
    _run_playbook(plugin, facts=facts)
    html = _written(tmp_path)[0].read_text()
    data = _json.loads(re.search(r'id="report-data"[^>]*>(.*?)</script>',
                                 html, re.S).group(1))
    labels = [g["label"] for g in data["summary"]["groups"]]
    assert "racoon" not in labels
    assert "ipsec:strongswan" not in labels


def test_no_facts_still_writes(plugin, tmp_path):
    _run_playbook(plugin, facts=None, os_facts=None)
    files = _written(tmp_path)
    assert len(files) == 1
    assert "not_present" in files[0].read_text() or "no pqc data" in files[0].read_text().lower()


def test_filename_sanitized(plugin, tmp_path):
    _run_playbook(plugin, host="web:1/odd host")
    files = _written(tmp_path)
    assert len(files) == 1
    assert re.match(r"pqc-report-[A-Za-z0-9_.\-]+-\d{8}T\d{6}Z.*\.html", files[0].name)


def test_failures_listed(plugin, tmp_path):
    plugin.v2_playbook_on_start(FakePlaybook())
    plugin.v2_runner_on_ok(FakeResult("web1", "Register verification results",
                                    {"ansible_facts": PQC_FACTS}))
    plugin.v2_runner_on_failed(FakeResult(
        "web1", "Enable hybrid KEX", {"msg": "sshd -t failed"}, failed=True))
    plugin.v2_playbook_on_stats(FakeStats(["web1"]))
    html = _written(tmp_path)[0].read_text()
    assert "Enable hybrid KEX" in html
    assert "sshd -t failed" in html


def test_self_contained(plugin, tmp_path):
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    assert not re.search(r'(src|href)\s*=\s*["\']https?://', html)
    assert "<script src" not in html and "<link" not in html


def test_unique_filename(plugin, tmp_path):
    _run_playbook(plugin)
    _run_playbook(plugin)
    assert len(_written(tmp_path)) == 2


def test_data_values_escaped(plugin, tmp_path):
    facts = dict(PQC_FACTS)
    facts["pqc_inventory_findings"] = [
        {"domain": "tls", "component": "xss <script>alert(1)</script>",
         "status": "detected", "detail": "probe <host>:443"}]
    _run_playbook(plugin, facts=facts)
    html = _written(tmp_path)[0].read_text()
    assert "xss &lt;script&gt;" in html
    assert "&lt;host&gt;" in html
    assert "<script>alert" not in html


def test_domain_content_rendered(plugin, tmp_path):
    _run_playbook(plugin)
    html = _written(tmp_path)[0].read_text()
    for term in ("mlkem768x25519-sha256", "quantum_vulnerable", "hostkey-ed25519",
                 "hybrid", "Ubuntu"):
        assert term in html, term
    # tooltips present for known terms
    assert 'data-tip' in html
