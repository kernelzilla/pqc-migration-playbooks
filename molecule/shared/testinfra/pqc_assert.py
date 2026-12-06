"""Shared PQC assertion helpers — imported by every role's testinfra
suite via `from pqc_assert import ...` (see conftest.py path shim).

Classification vocabulary (shared contract): pq-ready | hybrid |
classical-only | contained | unmeasured. `unmeasured` means the probe
could not run (service absent, port closed, no creds, toolchain too
old) — it is NEVER evidence of weak crypto.
"""

HYBRID_GROUPS = {
    "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
    "x25519_mlkem768", "p256_mlkem768", "p384_mlkem1024",
    "x448_mlkem768",
}
PURE_GROUPS = {"mlkem512", "mlkem768", "mlkem1024"}


def classify_tls_group(group: str) -> str:
    g = (group or "").lower()
    if g in HYBRID_GROUPS:
        return "hybrid"
    if g in PURE_GROUPS or g.startswith("ml-kem"):
        return "pq-ready"
    if not g:
        return "unmeasured"
    return "classical-only"


def classify_ssh_kex(kex: str) -> tuple:
    """Returns (classification, non_nist)."""
    k = (kex or "").lower()
    if "mlkem768x25519" in k:
        return "hybrid", False
    if "sntrup761" in k:
        return "hybrid", True
    if not k:
        return "unmeasured", False
    return "classical-only", False


def assert_tls_group(host, port=443, expected="hybrid", group="X25519MLKEM768", sni=None):
    """s_client probe → classification. Returns (classification, evidence)."""
    cmd = (
        "printf '' | openssl s_client -groups %s -tls1_3 -connect %s:%s "
        "%s -brief </dev/null 2>&1 | head -20"
        % (group, host, port, f"-servername {sni}" if sni else "")
    )
    out = host.run(cmd).stdout
    grp = ""
    for line in out.splitlines():
        if "Negotiated TLS1.3 group:" in line:
            grp = line.split(":", 1)[1].strip()
        elif "Server Temp Key:" in line:
            grp = line.split(":", 1)[1].strip().split(",")[0]
    cls = classify_tls_group(grp)
    assert cls == expected, f"TLS {host}:{port} -> {cls} (expected {expected}); evidence: {out[:200]}"
    return cls, out


def assert_ssh_kex(host, port=22):
    """sshd -T effective KEX + ssh -Q kex capability."""
    eff = host.run("sshd -T -C user=root,host=x,addr=1.2.3.4 2>/dev/null | grep -i '^kexalgorithms' || true").stdout
    caps = host.run("ssh -Q kex 2>/dev/null || true").stdout
    cls, non_nist = classify_ssh_kex(eff + caps)
    assert cls in ("hybrid", "pq-ready", "unmeasured"), f"unexpected ssh class {cls}"
    return cls, non_nist, eff


def assert_pkg_floor(host, name, floor, ver_cmd=None):
    """Version floor check via package manager query."""
    cmd = ver_cmd or (
        "dpkg-query -W -f='${Version}' %s 2>/dev/null || "
        "rpm -q %s --qf '%%{VERSION}' 2>/dev/null || "
        "pkg query '%%v' %s 2>/dev/null || "
        "pkg_info -V %s 2>/dev/null || true" % (name, name, name, name)
    )
    ver = host.run(cmd).stdout.strip()
    assert ver, f"package {name} not found"
    lo = host.run(
        "printf '%%s\\n%%s\\n' %s %s | sort -V | head -1" % (ver, floor)
    ).stdout.strip()
    assert lo == floor, f"{name} {ver} below floor {floor}"
    return ver


def assert_report_schema(report: dict):
    """Validate pqc-readiness JSON schema."""
    required_top = {"schema", "host", "timestamp", "os", "surfaces", "summary", "overall", "gates"}
    assert required_top <= set(report), f"missing keys: {required_top - set(report)}"
    valid = {"pq-ready", "hybrid", "classical-only", "contained", "unmeasured"}
    for s in report["surfaces"]:
        assert s["classification"] in valid, f"bad classification {s['classification']}"
        for f in ("name", "category", "nistQuantumSecurityLevel", "evidence", "floor_met", "remediation"):
            assert f in s, f"surface {s.get('name')} missing {f}"
    return True
