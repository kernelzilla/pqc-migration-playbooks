# Verification layer — operator & CI guide

The layer answers one question per host, with evidence: **which crypto
surfaces actually negotiate post-quantum algorithms right now, and
which still don't?** It asserts *negotiated* algorithms, never config
contents; it is read-only except report writes.

## Probe command reference (digest §8)

| Surface | Probe | Parses | Version gate |
|---|---|---|---|
| TLS | `openssl s_client -groups X25519MLKEM768 -tls1_3 -connect h:443 -brief` | `Negotiated TLS1.3 group:` / `Server Temp Key` | `-groups` PQ names need OpenSSL ≥3.5 native **or** oqsprovider names (`x25519_mlkem768`) on ≥3.0 |
| TLS enum | `openssl list -tls-groups` | group list | ≥3.5 only — `-kem-algorithms` works on all 3.x, `-signature-algorithms` needs ≥3.4 |
| SSH capability | `ssh -Q kex` | `mlkem768x25519-sha256`/`sntrup761` presence | client ≥9.9 for mlkem option |
| SSH effective | `sshd -T -C user=root,host=x,addr=1.2.3.4 \| grep kexalgorithms` | effective KEX order | `-C` connection spec required as root |
| SSH negotiated | `ssh -v -oKexAlgorithms=mlkem768x25519-sha256 h true 2>&1 \| grep 'kex: algorithm'` | negotiated KEX | client <9.9 → `Bad SSH2 KexAlgorithms` → `unmeasured` |
| SSH enum | `nmap --script ssh2-enum-algos -p 22 h` | KEX list | optional (`pqc_verify_use_nmap`) |
| TLS deep | `testssl.sh --jsonfile-pretty` | KEM/ML-DSA findings | ≥3.2; 3.2.3+ flags missing KEMs |
| strongSwan | `swanctl --list-sas` | main KE + `/KE<n>_ML_KEM_*` suffixes | ≥6.0.0 |
| libreswan | `ipsec whack --status` | `ML_KEM`/`addke`/`ppk` | ≥5.4 |
| WireGuard | `wg show <iface> preshared-keys` + `rp` daemon presence | non-empty PSK → `hybrid` | — |
| Packages | version queries | floors in `roles/verify/vars/floors.yml` | OpenSSL ≥3.5 / oqsprovider ≥0.12 (0.10 NetBSD) / OpenSSH ≥9.9,≥10.0 / strongSwan ≥6.0.0,≥6.0.2 / liboqs 0.16.0 / testssl ≥3.2.3 |

A probe the local toolchain cannot express → `unmeasured` **with a
reason** — never `classical-only`. An unreachable endpoint is also
`unmeasured`: a closed port is not evidence of weak crypto.

## Classification definitions

- `pq-ready` — pure or standards-track PQ negotiated (pure MLKEM group;
  mlkem768x25519 with no classical fallback required).
- `hybrid` — RFC 10024 hybrid group or `mlkem768x25519-sha256`
  negotiated (the correct default). `sntrup761x25519` is a non-NIST PQ
  hybrid → `hybrid` with `non_nist: true`.
- `classical-only` — X25519/P-256/RSA-era algorithms only.
- `contained` — known-weak surface deliberately isolated (e.g. racoon).
- `unmeasured` — probe impossible. Excluded from the overall ordering;
  gates only via `pqc_verify_fail_on_unmeasured`/`pqc_strict`.

Overall = worst-severity present; severity ordering
`pq-ready` > `hybrid` > `contained` > `classical-only` (lowest wins).

## Report schema (`fluxcapacitor.pqc/pqc-readiness/1`)

```json
{
  "schema": "fluxcapacitor.pqc/pqc-readiness/1",
  "host": "string", "timestamp": "ISO8601",
  "os": {"distribution": "", "version": "", "family": ""},
  "surfaces": [{
    "name": "host:port|surface", "category": "tls|ssh|ipsec|wireguard|pki|packages",
    "algorithm": "negotiated alg", "classification": "hybrid",
    "nistQuantumSecurityLevel": 192, "non_nist": false,
    "evidence": "parsed probe output", "floor_met": true,
    "remediation": "..."
  }],
  "summary": {"pq-ready": 0, "hybrid": 0, "classical-only": 0, "contained": 0, "unmeasured": 0},
  "overall": "hybrid",
  "negative_tests": {}, "effective_config": {}, "gates": {}
}
```

`nistQuantumSecurityLevel` (CBOM/cdxgen-style): ML-KEM-512-class →
`128`, ML-KEM-768-class → `192`, ML-KEM-1024-class → `256`,
`0`/`classical` for classical-only.

## Gate variables

| Var | Default | Effect |
|---|---|---|
| `pqc_verify_fail_on_classical` | false | `true` → `fail` listing offending surfaces + remediations (CI gate); `false` → warning + report entry (rollout mode) |
| `pqc_verify_fail_on_unmeasured` | false | opt-in unmeasured gate |
| `pqc_strict` | false | escalates `unmeasured` → gate regardless |
| `pqc_verify_negative_tests` | false | runs non-disruption proofs |

**Non-disruption proof**: under the hybrid profile a classical-only
client (X25519-only `s_client`) MUST still connect — asserted pass;
under a pure profile it must fail-or-warn by design; a pure endpoint
that still negotiates X25519 is flagged `misconfig`.

## Molecule matrix

Docker-capable images, openssl-3.0-vs-3.5 split:

| Family | 3.0/provider-gap path | 3.5/default-on path |
|---|---|---|
| Debian/Ubuntu | `ubuntu:24.04`, `debian:12` | `ubuntu:26.04`, `debian:trixie` |
| EL | `rockylinux:9`/`almalinux:9` | `almalinux:10` |
| SUSE | `opensuse/leap:15.6` | `opensuse/leap:16` (or `opensuse/tumbleweed`) |

**BSDs**: Docker cannot run FreeBSD/NetBSD — use delegated driver +
Vagrant (`freebsd/FreeBSD-15.0-RELEASE`, `generic/freebsd14`,
`generic/netbsd10`); platform naming convention `freebsd15`,
`netbsd10`, … shared across role scenarios.

Every role `molecule.yml` includes `check` (check-mode run) and
`idempotence` in `test_sequence`; `verify` runs the shared testinfra
suite (`molecule/shared/testinfra/`, importable via
`from pqc_assert import ...`) plus a real `openssl s_client` assertion
where the role deployed a listener.

## scripts/pqc-report.sh

Standalone POSIX-sh reporter for hosts Ansible can't reach
(FreeBSD/NetBSD base sh, dash, bash — no bashisms). Emits the
identical JSON schema to stdout/`--out`, plus `--markdown`.
`--fail-on-classical` mirrors `pqc_verify_fail_on_classical`.
Exit: 0 clean, 1 classical found (with the flag), 2 usage/env error.
Fleet merge of host fragments: `jq -s '{fleet: .}'
reports/pqc-readiness-*.json > reports/pqc-readiness-fleet.json`.

## GitHub Actions skeleton

```yaml
name: pqc-verify
on: [push, pull_request]
jobs:
  molecule:
    strategy:
      matrix:
        role: [inventory, tls, ssh, vpn, pki, verify]
        image: [ubuntu:24.04, debian:trixie]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install ansible-core molecule molecule-plugins[docker] pytest-testinfra
      - run: |
          cd roles/${{ matrix.role }}
          molecule test
  verify-smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install ansible-core
      - run: ansible-playbook -i inventory/localhost playbooks/verify.yml --check
      - uses: actions/upload-artifact@v4
        if: always()
        with: {name: pqc-readiness, path: reports/}
# BSD jobs run on self-hosted runners / Vagrant — not GH-hosted.
```

## Out-of-band use

Copy `scripts/pqc-report.sh` to any host, run `sh pqc-report.sh
--tls host:443 --ssh host --out report.json` — schema-identical output
merges into the fleet report.

Future work (out of scope today): Prometheus exporter/continuous
monitoring, full CycloneDX CBOM export (we borrow
`nistQuantumSecurityLevel` semantics only).
