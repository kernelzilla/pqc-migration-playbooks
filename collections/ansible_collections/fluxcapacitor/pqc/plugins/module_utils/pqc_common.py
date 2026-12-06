# -*- coding: utf-8 -*-
"""Shared helpers for the fluxcapacitor.pqc collection.

Pure logic only — no Ansible imports at module top level — so every
function is unit-testable in isolation. Classification vocabulary and
the negotiated-algorithm tables mirror the inventory role's report
schema (`docs/pqc-research-digest.md` §5 baseline) so plugin output
stays schema-compatible with `pqc_verify_results` payloads.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re

CLASSIFICATIONS = (
    "pqc_native",
    "hybrid_capable",
    "classical_only",
    "quantum_vulnerable",
    "symmetric_safe",
    "unknown",
)

_PQC_NATIVE = (
    "mlkem512", "mlkem768", "mlkem1024",
    "mldsa44", "mldsa65", "mldsa87",
    "slhdsa-sha2-128s", "slhdsa-sha2-192s", "slhdsa-sha2-256s",
    "slh-dsa", "ml-kem", "ml-dsa",
    "ssh-mldsa44", "mlkem1024nistp384-sha384",
)
_HYBRID = (
    "x25519mlkem768", "x25519-ml-kem-768",
    "mlkem768x25519-sha256", "mlkem512x25519-sha256",
    "x448mlkem1024", "secp384r1mlkem1024", "secp256r1mlkem768",
    "sntrup761x25519",  # non-NIST hybrid — caller checks non_nist flag
)
_SYMMETRIC_SAFE = (
    "aes-256-gcm", "aes256gcm", "aes-256-cbc", "aes256ctr",
    "chacha20-poly1305", "sha384", "sha-384", "sha512", "sha-512",
    "sha3-", "shake",
)
_QUANTUM_VULNERABLE = (
    "rsa1024", "rsa2048", "rsa-2048", "dh1024", "dh2048",
    "secp256r1", "p-256", "prime256v1", "nistp256",
    "ecdh-sha2-nistp256", "ecdsa-sha2-nistp256",
    "x25519-sha256",  # bare X25519 w/o hybrid component
    "diffie-hellman-group1", "diffie-hellman-group14",
    "ecdsa-sha2-nistp384", "ecdh-sha2-nistp384", "secp384r1", "p-384",
    "secp521r1", "p-521",
    "ssh-ed25519", "ed25519",  # hard-deprecated except ssh-mldsa44-ed25519
    "rsa-sha2", "ssh-rsa", "rsa3072", "rsa4096", "rsa8192",
)


def version_at_least(current, floor):
    """True if dotted version `current` >= `floor` (e.g. '3.5.0' >= '3.5')."""
    def _pad(v):
        parts = re.findall(r"\d+", str(v))
        return [int(p) for p in parts] or [0]

    a, b = _pad(current), _pad(floor)
    n = max(len(a), len(b))
    a += [0] * (n - len(a))
    b += [0] * (n - len(b))
    return a >= b


def classify_algorithm(name):
    """Classify an algorithm string into the inventory schema vocabulary."""
    if not name:
        return "unknown"
    n = str(name).lower()
    if "ssh-mldsa44-ed25519" in n:
        return "hybrid_capable"  # composite spec embeds Ed25519
    if any(t in n for t in _HYBRID):
        return "hybrid_capable"
    if any(t in n for t in _PQC_NATIVE):
        return "pqc_native"
    if any(t in n for t in _SYMMETRIC_SAFE):
        return "symmetric_safe"
    if any(t in n for t in _QUANTUM_VULNERABLE):
        return "quantum_vulnerable"
    if any(t in n for t in ("aes", "sha2", "sha256", "hmac")):
        return "symmetric_safe"
    if any(t in n for t in ("rsa", "dsa", "ecdsa", "ecdh", "dh-", "kex")):
        return "classical_only"
    return "unknown"


def merge_verify_result(results, domain, payload):
    """Return a copy of `results` with `results[domain] = payload` merged.

    `results` may be None/empty; `payload` must be a mapping. Mirrors
    the per-role `set_fact` merge used for `pqc_verify_results` so
    plugins can normalize host facts identically.
    """
    out = dict(results or {})
    out[str(domain)] = dict(payload or {})
    return out


def harvest_domain_state(hostvars):
    """Normalize all registration interfaces into per-domain blocks.

    Folds `pqc_verify_results.<domain>` (primary), `pqc_<domain>_findings`,
    `pqc_<domain>_capable`, `pqc_platform_facts`, `pqc_surfaces[]`, and
    `pqc_status` into {domain: {status, findings, capable, detail}}.
    A domain with neither interface present is 'not_present'.
    """
    domains = ("inventory", "policy", "tls", "ssh", "vpn", "pki",
               "verify", "contain")
    vr = hostvars.get("pqc_verify_results") or {}
    surfaces = hostvars.get("pqc_surfaces") or []
    status = hostvars.get("pqc_status") or {}
    out = {}
    for d in domains:
        block = dict(vr.get(d) or {})
        findings = hostvars.get("pqc_%s_findings" % d)
        if findings is None:
            findings = [s for s in surfaces
                        if isinstance(s, dict) and s.get("surface") == d]
        capable = hostvars.get("pqc_%s_capable" % d)
        if d == "policy" and "platform_facts" not in block:
            pf = hostvars.get("pqc_platform_facts")
            if pf:
                block["platform_facts"] = pf
        block.setdefault("status", status.get(d) or
                         ("applied" if block or findings or capable is not None
                          else "not_present"))
        if findings is not None:
            block.setdefault("findings", findings)
        if capable is not None:
            block.setdefault("capable", capable)
        out[d] = block
    return out
