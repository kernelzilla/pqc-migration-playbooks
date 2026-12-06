# Containment — NSA step 6: document → segment → monitor

Some services cannot migrate to post-quantum cryptography today:
abandoned daemons (racoon), vendor-EOL appliances, TLS 1.2-only
peers with no hybrid-group path, platforms awaiting vendor PQ
support. The `contain` role makes that gap a managed, auditable
surface rather than an invisible risk.

## The three actions

### 1. Document — exception records

Every unfixable service gets an exception record in
`{{ pqc_contain_exceptions_dir }}` (JSON + Markdown):

```yaml
pqc_contain_findings:
  - product: racoon
    service: isakmp
    port: "500/udp"
    algorithm: IKEv1-DH
    reason_unfixable: abandoned daemon — upstream dead since 2014
    criticality: high
    owner: net-ops
    path_forward: replace with strongSwan >=6.0.2 before 2030-12-31
```

Every record **must** carry a `path_forward`. `pqc_strict: true`
fails the play on missing ones; otherwise the role warns. The
governing dates are baked into every record:

| date | obligation |
|---|---|
| 2030-12-31 | phase out equipment that can't support CNSA 2.0 |
| 2031-12-31 | CNSA 2.0 required for all protocol use |
| 2035 | NIST IR 8547 disallowance of quantum-vulnerable public-key algorithms |

### 2. Segment — opt-in only

`pqc_contain_segment: true` scopes non-PQ listeners to
`pqc_contain_allowed_sources` CIDRs via additive nftables rules
(Linux) or pf anchor blocks (BSD). Rules are tagged
`pqc-contain:<service>` so rollback removes exactly what was added —
nothing else is touched, existing policy is never flushed.

> **Segmentation is compensation, not cure.** A firewall rule does
> not make `isakmp:500` quantum-safe; it narrows who can reach the
> gap while the phase-out clock runs. The 2030-12-31 obligation
> still applies.

### 3. Monitor — scheduled weak-crypto detection

`scripts/detect-weak-crypto.sh` is installed to
`/usr/local/sbin/detect-weak-crypto.sh` and scheduled via a systemd
timer (`OnCalendar=weekly`) or cron (non-systemd / BSD). It wraps:

- **testssl.sh ≥3.2** (`--jsonfile`) for TLS targets — flags missing
  PQ KEM, classical-only cipher sets, TLS 1.2-only services
- **nmap `ssh2-enum-algos`** for `:22` targets — checks for
  `mlkem768x25519-sha256` / `sntrup761x25519-sha512` in advertised KEX
- **CNSA-1.0 floor evaluation** per target:

| observed crypto | classification |
|---|---|
| `X25519MLKEM768` / ML-KEM hybrid negotiated | `PASS` |
| TLS 1.3 without a PQ/hybrid group | `WARNING` |
| TLS 1.2-only **but** ECDHE-P384 + AES-256-GCM + SHA-384 | `CONDITIONAL-EXCEPTION` |
| anything below that floor | `VIOLATION` |

Exit contract: `0` pass/nothing-to-scan, `1` findings, `2` usage/env
error. Missing testssl.sh/nmap produces `SKIP` lines, not failure —
the scanner never breaks a scheduling pipeline.

Reports land as `<ts>-weakcrypto.json` (NDJSON-in-array) +
`<ts>-summary.txt` under `{{ pqc_contain_report_dir }}`.

### 4. SIEM stub

`/usr/local/libexec/pqc-siem-hook.sh` tails the report directory and
emits NDJSON events (`timestamp, host, service, check, severity,
detail`) to syslog `local4`/`security`; set
`pqc_contain_siem_webhook` to also POST each event. This is an
**integration stub** — wire it into your real pipeline; it is never
required for the playbook to succeed.

## Auto-discovery

With `pqc_contain_findings: []` the role probes for the obvious
cases itself: an installed/enabled racoon, an sshd whose effective
and capability KEX lists lack any `mlkem768x25519`/`sntrup761`
entry, and common TLS listener ports for the target file. Treat
auto-discovered records as a floor, not an audit — feed real
findings from the `inventory`/`verify` roles for coverage.

## Running

```sh
ansible-playbook playbooks/contain.yml -e pqc_contain_findings="$(cat findings.yml)"
ansible-playbook playbooks/contain.yml -e pqc_contain_segment=true -e 'pqc_contain_allowed_sources=["10.4.0.0/16"]'
```

## Rollback

Handler `Rollback contain` (or `tasks/rollback.yml`) removes the
timer/cron, installed script, SIEM stub, and every
`pqc-contain:*`-tagged rule. Exception records under
`{{ pqc_contain_exceptions_dir }}` are **retained** — they are audit
documents; deleting them would destroy the paper trail the
containment phase exists to create.
