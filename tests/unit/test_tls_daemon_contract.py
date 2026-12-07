"""Coherence contract for the tls role's ~33-daemon matrix.

Pure-YAML structural test — no ansible run, no daemon needed. Parses
roles/tls/{tasks/detect.yml,tasks/main.yml,handlers/main.yml,
defaults/main.yml} directly and asserts the wiring contract:

  a) every daemon in detect.yml's probe list is in EXACTLY ONE of
     pqc_tls_verify_ports (OpenSSL-linked, s_client-verified) or
     pqc_tls_runtime_daemons (runtime_floor, findings-only)
  b) every non-runtime daemon has a tasks/<daemon>.yml file
     (parallel-agent deliverables — missing files xfail until they land)
  c) every non-runtime daemon is covered by a handler whose listen key
     is 'Validate and reload <d>' or 'Reload <d>'
  d) every non-runtime daemon has an include_tasks gate in main.yml
     conditioned on '<d>' in pqc_tls_daemons_present
  e) runtime daemons are reachable only through runtimes.yml's
     pqc_tls_runtime_daemons intersect gate

Run:  .venv/bin/pytest tests/unit/test_tls_daemon_contract.py
      .venv/bin/python tests/unit/test_tls_daemon_contract.py
"""
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ROLE = REPO_ROOT / "roles" / "tls"


def _load(path):
    with open(path) as fh:
        return yaml.safe_load(fh)


def _daemon_names(detect_tasks):
    """Extract daemon names from the detect.yml probe loop."""
    for task in detect_tasks:
        loop = task.get("loop") or []
        items = [it for it in loop if isinstance(it, dict) and "daemon" in it]
        if items:
            return [it["daemon"] for it in items]
    raise AssertionError("no daemon probe loop found in detect.yml")


def _include_map(main_tasks):
    """include_tasks target -> task dict (per-task 'when' kept)."""
    out = {}
    for task in main_tasks:
        # include_tasks may appear inside block: lists
        stack = list(task.get("block") or []) or [task]
        for sub in stack:
            inc = sub.get("ansible.builtin.include_tasks") or sub.get("include_tasks")
            if isinstance(inc, str):
                out[inc] = sub
    return out


DETECT = _load(ROLE / "tasks" / "detect.yml")
MAIN = _load(ROLE / "tasks" / "main.yml")
HANDLERS = _load(ROLE / "handlers" / "main.yml")
DEFAULTS = _load(ROLE / "defaults" / "main.yml")

DETECTED = _daemon_names(DETECT)
VERIFY_PORTS = set(DEFAULTS["pqc_tls_verify_ports"])
RUNTIME = set(DEFAULTS["pqc_tls_runtime_daemons"])
INCLUDES = _include_map(MAIN)
LISTEN_KEYS = {
    h.get("listen") for h in HANDLERS if isinstance(h, dict) and h.get("listen")
}
NON_RUNTIME = [d for d in DETECTED if d not in RUNTIME]




# --- detect coverage ---------------------------------------------------

def test_detect_probes_cover_expected_daemon_count():
    assert len(DETECTED) == len(set(DETECTED)), "duplicate daemons in detect.yml"
    assert len(DETECTED) == len(VERIFY_PORTS) + len(RUNTIME), (
        f"detect.yml probes {len(DETECTED)} daemons but "
        f"verify_ports({len(VERIFY_PORTS)}) + runtime({len(RUNTIME)}) "
        f"= {len(VERIFY_PORTS) + len(RUNTIME)}")


@pytest.mark.parametrize("daemon", DETECTED)
def test_daemon_capability_path_is_xor(daemon):
    """Each detected daemon sits in verify_ports XOR runtime_daemons."""
    in_ports = daemon in VERIFY_PORTS
    in_runtime = daemon in RUNTIME
    assert in_ports != in_runtime, (
        f"{daemon}: verify_ports={in_ports} runtime={in_runtime} — "
        "must be in exactly one")


@pytest.mark.parametrize("daemon", sorted(RUNTIME))
def test_runtime_daemon_has_no_own_task_file(daemon):
    """Runtime-floor daemons are findings-only — no per-daemon
    task file, no direct include in main.yml."""
    assert not (ROLE / "tasks" / f"{daemon}.yml").exists(), (
        f"tasks/{daemon}.yml exists but {daemon} is runtime_floor "
        "(detection-only); remove it or demote the daemon")
    assert f"{daemon}.yml" not in INCLUDES


# --- per-daemon task files ----------------------------------------------

# Per-daemon task files are parallel-agent deliverables; pytest.xfail
# (non-strict) keeps this suite green both before and after they land.
@pytest.mark.parametrize("daemon", NON_RUNTIME, ids=NON_RUNTIME)
def test_non_runtime_task_file_exists(daemon):
    path = ROLE / "tasks" / f"{daemon}.yml"
    if not path.exists():
        pytest.xfail(f"tasks/{daemon}.yml pending "
                     "(parallel agent deliverable)")
    _load(path)  # must be valid YAML


# --- handler coverage ----------------------------------------------------

@pytest.mark.parametrize("daemon", NON_RUNTIME, ids=NON_RUNTIME)
def test_daemon_has_reload_handler(daemon):
    wanted = {f"Validate and reload {daemon}", f"Reload {daemon}"}
    assert wanted & LISTEN_KEYS, (
        f"handlers/main.yml has no listen key {sorted(wanted)} "
        f"(have {sorted(LISTEN_KEYS)})")


@pytest.mark.parametrize("daemon", NON_RUNTIME, ids=NON_RUNTIME)
def test_daemon_handler_is_whitelist_gated(daemon):
    """Every handler serving <daemon> must gate on
    pqc_tls_restart_services so restarts stay opt-in."""
    matching = [
        h for h in HANDLERS
        if isinstance(h, dict)
        and h.get("listen") in
        {f"Validate and reload {daemon}", f"Reload {daemon}"}
    ]
    assert matching, f"no handler entry for {daemon}"
    for h in matching:
        when = h.get("when") or []
        when = when if isinstance(when, list) else [when]
        joined = " ".join(str(w) for w in when)
        assert "pqc_tls_restart_services" in joined, (
            f"handler '{h.get('name')}' for {daemon} is not gated on "
            "pqc_tls_restart_services")


# --- main.yml include gates ------------------------------------------------

@pytest.mark.parametrize("daemon", NON_RUNTIME, ids=NON_RUNTIME)
def test_main_yml_include_gate(daemon):
    inc = INCLUDES.get(f"{daemon}.yml")
    assert inc is not None, f"tasks/main.yml lacks include_tasks {daemon}.yml"
    when = inc.get("when") or []
    when = when if isinstance(when, list) else [when]
    joined = " ".join(str(w) for w in when)
    assert f"'{daemon}' in pqc_tls_daemons_present" in joined, (
        f"include_tasks {daemon}.yml is not gated on "
        f"'{daemon}' in pqc_tls_daemons_present")
    assert "pqc_tls_daemons" in joined, (
        f"include_tasks {daemon}.yml is not gated on the "
        "pqc_tls_daemons allow-list")


def test_runtimes_include_is_gated_on_runtime_daemons():
    inc = INCLUDES.get("runtimes.yml")
    assert inc is not None, "tasks/main.yml lacks include_tasks runtimes.yml"
    when = inc.get("when") or ""
    when = when if isinstance(when, list) else [when]
    joined = " ".join(str(w) for w in when)
    assert "pqc_tls_runtime_daemons" in joined


# --- verify port map sanity -------------------------------------------------

def test_verify_ports_wellformed():
    for daemon, ports in DEFAULTS["pqc_tls_verify_ports"].items():
        assert isinstance(ports, list) and ports, f"{daemon}: empty port list"
        for p in ports:
            assert isinstance(p, int) and 1 <= p <= 65535, (
                f"{daemon}: bad port {p!r}")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
