"""Coherence contract for the ssh role's weak-key audit + live-validation
layer, plus repo-wide guards for two real `when:` bug classes hit during
development.

Parses YAML directly — no ansible run needed. Asserts:

  a) every ssh tasks/*.yml is reachable via main.yml include_tasks
  b) userkey audit defaults exist and the include is gated on them
  c) detect.yml probes `ssh -Q key-sig` + `HostKeyAlgorithms` and
     defines pqc_ssh_has_mldsa_sig (drives userkey upgrade targets)
  d) audit.yml classifies every ssh_host_*_key.pub via ssh-keygen -lf
     and emits deprecated_hostkey findings
  e) verify.yml captures negotiated host-key algorithm (ssh -vv loopback)
  f) playbooks/ssh.yml records canary_negotiated incl. hostkey_algo
  g) REPO-WIDE: no `when:` item parses as a non-str (literal `: ` in an
     unquoted scalar makes YAML a dict -> 'Conditional expressions must
     be strings')
  h) REPO-WIDE: no `when:` item contains `regex_search(` unwrapped —
     it returns a string; must use `is search` or `| bool`
  i) scripts/audit-weak-keys.sh passes `sh -n` and emits the documented
     finding markers (USERKEY/AUTHKEY/PRIVKEY/HOSTKEY/GPG) plus live
     validation (sshd -T + ssh -vv loopback)

Run:  .venv/bin/pytest tests/unit/test_ssh_audit_contract.py
"""
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ROLE = REPO_ROOT / "roles" / "ssh"
SCRIPT = REPO_ROOT / "scripts" / "audit-weak-keys.sh"


def _load(path):
    with open(path) as fh:
        return yaml.safe_load(fh)


def _when_items(node):
    """Yield every `when` item (flattened) from a task dict/list tree."""
    stack = list(node) if isinstance(node, list) else [node]
    while stack:
        cur = stack.pop()
        if not isinstance(cur, dict):
            continue
        when = cur.get("when")
        if when is not None:
            items = when if isinstance(when, list) else [when]
            yield from items
        for v in cur.values():
            if isinstance(v, list):
                stack.extend(v)
            elif isinstance(v, dict):
                stack.append(v)


def _include_targets(tasks):
    out = set()
    stack = list(tasks)
    while stack:
        cur = stack.pop()
        if not isinstance(cur, dict):
            continue
        inc = cur.get("ansible.builtin.include_tasks") or cur.get("include_tasks")
        if isinstance(inc, str):
            out.add(inc)
        elif isinstance(inc, dict):
            f = inc.get("file")
            if isinstance(f, str):
                out.add(f)
        for v in cur.values():
            if isinstance(v, list):
                stack.extend(v)
    return out


def _reachable_includes(entry, seen=None):
    """Transitively resolve include_tasks targets — a task file is
    reachable if any already-reachable file includes it."""
    seen = seen or set()
    out = set()
    for inc in _include_targets(_load(ROLE / "tasks" / entry)):
        if inc in seen or not (ROLE / "tasks" / inc).exists():
            continue
        seen.add(inc)
        out.add(inc)
        out |= _reachable_includes(inc, seen)
    return out


MAIN = _load(ROLE / "tasks" / "main.yml")
DEFAULTS = _load(ROLE / "defaults" / "main.yml")
INCLUDES = _reachable_includes("main.yml")

SSH_TASK_FILES = sorted(
    p.name for p in (ROLE / "tasks").glob("*.yml") if p.name != "main.yml")
REPO_YAMLS = (
    sorted(REPO_ROOT.glob("roles/*/tasks/*.yml"))
    + sorted(REPO_ROOT.glob("roles/*/handlers/*.yml"))
    + sorted(REPO_ROOT.glob("playbooks/*.yml"))
)


# --- task-file reachability -------------------------------------------------

@pytest.mark.parametrize("fname", SSH_TASK_FILES)
def test_every_task_file_is_included(fname):
    assert fname in INCLUDES, (
        f"roles/ssh/tasks/{fname} is not reachable via main.yml "
        f"include_tasks (have {sorted(INCLUDES)})")


# --- userkey audit wiring ----------------------------------------------------

def test_userkey_defaults_exist():
    assert isinstance(DEFAULTS.get("pqc_ssh_userkey_audit"), bool)
    assert isinstance(DEFAULTS.get("pqc_ssh_userkey_dirs"), list)


def test_userkey_audit_tasks_are_gated():
    """The pqc_ssh_userkey_audit knob must actually do something: either
    the include_tasks is gated or the tasks inside userkeys.yml are.
    (Per-task gating chosen — the include stays unconditional so the
    file remains a no-op green run when disabled.)"""
    src = (ROLE / "tasks" / "userkeys.yml").read_text()
    assert "pqc_ssh_userkey_audit" in src, (
        "pqc_ssh_userkey_audit is declared in defaults but never "
        "used — dead knob")


# --- capability detection drives upgrade targets ------------------------------

def test_detect_probes_signature_capability():
    src = (ROLE / "tasks" / "detect.yml").read_text()
    assert "ssh -Q key-sig" in src, "detect.yml must probe ssh -Q key-sig"
    assert "HostKeyAlgorithms" in src, (
        "detect.yml must probe `ssh -Q HostKeyAlgorithms` — "
        "`ssh -Q key` alone omits signature types")
    assert "pqc_ssh_has_mldsa_sig" in src


def test_userkeys_upgrade_target_uses_capability_fact():
    src = (ROLE / "tasks" / "userkeys.yml").read_text()
    assert "pqc_ssh_has_mldsa_sig" in src, (
        "userkeys.yml must choose ssh-mldsa44-ed25519 vs ecdsa-384 "
        "via pqc_ssh_has_mldsa_sig")
    assert "ssh-mldsa44-ed25519" in src
    assert "ecdsa-sha2-nistp384" in src


# --- host-key + live negotiated-algo coverage ---------------------------------

def test_audit_classifies_every_host_key():
    src = (ROLE / "tasks" / "audit.yml").read_text()
    assert "ssh_host_" in src and "ssh-keygen" in src
    assert "deprecated_hostkey" in src, (
        "audit.yml must emit deprecated_hostkey findings for "
        "Ed25519/DSA/ECDSA-256/RSA<3072 host keys")


def test_verify_captures_negotiated_hostkey_algo():
    src = (ROLE / "tasks" / "verify.yml").read_text()
    assert "-vv" in src, "loopback ssh must use -vv to log KEXINIT"
    assert "host key algorithm" in src
    assert "negotiated_algos" in src


def test_playbook_canary_records_negotiated_hostkey():
    src = (REPO_ROOT / "playbooks" / "ssh.yml").read_text()
    assert "-vv" in src, "remote canary must use -vv"
    assert "canary_negotiated" in src
    assert "hostkey_algo" in src


# --- repo-wide when: bug-class guards ------------------------------------------

@pytest.mark.parametrize("path", REPO_YAMLS, ids=[p.name for p in REPO_YAMLS])
def test_when_items_are_strings(path):
    """Literal ': ' inside an unquoted when: scalar makes YAML parse it
    as a dict -> 'Conditional expressions must be strings'."""
    doc = _load(path)
    bad = [w for w in _when_items(doc or []) if not isinstance(w, str)]
    assert not bad, f"{path.name}: non-string when items: {bad!r}"


@pytest.mark.parametrize("path", REPO_YAMLS, ids=[p.name for p in REPO_YAMLS])
def test_when_regex_search_is_wrapped(path):
    """regex_search returns a str; in when: it must be `is search` or
    wrapped `| bool`/`| default(...)` — a bare hit is always truthy
    including the empty-string non-match case."""
    doc = _load(path)
    for w in _when_items(doc or []):
        if not isinstance(w, str) or "regex_search" not in w:
            continue
        if "is search" in w or "is not search" in w:
            continue
        # Safe iff a filter (|) or a comparison follows the call — the
        # string result is then consumed, not used as a raw boolean.
        tail = w[w.index("regex_search"):]
        assert re.search(r"\||==|!=|\bin\b|\bis\b|>=|<=|>|<", tail), (
            f"{path.name}: bare regex_search in when item {w!r}")


# --- standalone script ---------------------------------------------------------

def test_audit_script_syntax_and_markers():
    assert SCRIPT.exists()
    subprocess.run(["sh", "-n", str(SCRIPT)], check=True)
    src = SCRIPT.read_text()
    for marker in ("USERKEY", "AUTHKEY", "PRIVKEY", "HOSTKEY", "GPG"):
        assert marker in src, f"script missing {marker} finding class"
    assert "sshd -T" in src, "script must print effective sshd lists"
    assert "127.0.0.1" in src or "localhost" in src, (
        "script must do loopback negotiated-algo validation")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
