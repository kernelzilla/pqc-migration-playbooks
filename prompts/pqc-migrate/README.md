---
name: readme
order: 0
depends_on: []
delivers: []
---
# pqc-migrate prompt set — index

## Objective

This directory is an ordered set of **generation prompts**. Each numbered file
(except `00-shared-context.md`, which is a shared preamble) is a self-contained
specification that, when fed to a capable AI coding agent — or used directly as
a human implementation spec — generates real, reviewable content for this
repository: Ansible roles, playbooks, scripts, Molecule scenarios, CI, and the
`fluxcapacitor.pqc` collection.

Together the set builds the full mission described in the repo
[`README.md`](../../README.md): converting hosts to post-quantum cryptography
(PQC) by default, non-disruptively, across Ubuntu 24.04/25.10/26.04+, Debian
12/13/14, RHEL/EL 9.x–10.x (+ Alma/Rocky/Oracle/CentOS Stream), SLES 15 SP6+ /
16.x / Leap / Tumbleweed, FreeBSD 14.x/15.x, and NetBSD 10.x/11.x.

Every prompt in this set instructs the builder to read
[`docs/pqc-research-digest.md`](../../docs/pqc-research-digest.md) (the verified
Dec-2026 fact baseline) and obey [`AGENTS.md`](../../AGENTS.md) (the
non-negotiable safety rules). The prompts are the source of truth for *what*
gets built; the digest is the source of truth for *facts*; AGENTS.md is the
source of truth for *how* it must behave.

## Context and facts

How the set is used:

1. **Always prepend `00-shared-context.md`.** It contains the mission
   statement, the target OS matrix, the condensed verified-fact baseline
   (algorithm names, version floors, CNSA 2.0 / NIST IR 8547 deadlines), the
   non-negotiable safety rules, and the naming/tag/variable conventions. Every
   other prompt is written assuming that preamble is in context. When feeding a
   prompt to an agent, concatenate `00-shared-context.md` + the prompt file.
2. **Build in dependency order** (see the graph in Requirements). Later prompts
   consume interfaces (roles, variables, report schemas) produced by earlier
   ones.
3. **Domain prompts (20–50) and platform prompts (60–64) run after shared
   scaffolding.** The inventory role from `10-inventory` defines the report
   schema and fact-gathering patterns all other roles reuse. Platform prompts
   specialize the domain roles per OS family.
4. **Each prompt's Acceptance criteria gate the next.** Do not proceed to a
   dependent prompt until the current one lints clean, is idempotent, and meets
   its acceptance list.

## Deliverables

| File | Order | Scope | Depends on (declared) | Delivered repo paths |
|---|---|---|---|---|
| `00-shared-context.md` | 00 | Shared preamble: mission, OS matrix, fact baseline, safety rules, `pqc_*` conventions | — | *(none — preamble only)* |
| `10-inventory.md` | 10 | Crypto-inventory role + read-only audit script (NSA CSA step 1: enumerate all crypto, flag critical exposure) | 00 | `roles/inventory/` (incl. `molecule/`), `playbooks/inventory.yml`, `scripts/crypto-audit.sh` |
| `20-tls.md` | 20 | TLS 1.3 hybrid/PQC conversion role: OpenSSL 3.5+/oqsprovider, group lists, nginx/Apache/haproxy, weak-curve removal | 00 | `roles/tls/`, `playbooks/tls.yml`, `scripts/verify-tls.sh` |
| `30-ssh.md` | 30 | Staged OpenSSH KEX migration to `mlkem768x25519-sha256`; client `ssh_config`; composite host-key sigs where supported | 00 | `roles/ssh/`, `playbooks/ssh.yml`, `scripts/verify-ssh.sh` |
| `40-vpn.md` | 40 | IKEv2 ML-KEM (RFC 9370/8784) for strongSwan ≥6.0.0 / libreswan ≥5.4+NSS≥3.118.1; WireGuard + Rosenpass | 00 | `roles/vpn/`, `playbooks/vpn.yml`, `scripts/verify-vpn.sh`, `docs/vpn-pqc.md` |
| `50-pki.md` | 50 | PQC-capable CA/root guidance, ML-DSA and hybrid cert issuance, trust-store and reissuance tracking | 00 | `roles/pki/`, `playbooks/pki.yml`, `scripts/pqc-ca.sh`, `docs/pki-pqc.md` |
| `60-rhel-family.md` | 60 | RHEL/EL 9–10 (+ clones) platform policy: crypto-policies `DEFAULT:PQ`/`TEST-PQ`/`NO-PQ`, package floors, FIPS notes | 00, 10 | `roles/platform_rhel/`, `playbooks/platform.yml` *(shared)*, `docs/platform-rhel.md` |
| `61-ubuntu-debian.md` | 61 | Ubuntu/Debian platform policy: OpenSSL 3.5 availability (26.04/13+), bookworm-backports OpenSSH, oqsprovider source-build path | 00, 10 | `roles/platform_debian/`, `playbooks/platform.yml` *(shared)*, `docs/platform-debian-family.md` |
| `62-suse.md` | 62 | SLES/Leap/Tumbleweed platform policy: SUSE crypto-policies, leancrypto GnuTLS, OBS `network:vpn` strongSwan | 00, 10 | `roles/platform_suse/`, `playbooks/platform.yml` *(shared)*, `docs/platform-suse.md` |
| `63-freebsd.md` | 63 | FreeBSD 14/15 platform policy: base vs ports OpenSSL, openssl-oqsprovider port, pkg crypto set | 00, 10 | `roles/platform_freebsd/`, `docs/platform-freebsd.md`, `docs/testing-freebsd.md` |
| `64-netbsd.md` | 64 | NetBSD 10/11 platform policy: pkgsrc OpenSSL/OpenSSH, source builds for IKE, racoon containment flag | 00, 10 | `roles/platform_netbsd/`, `docs/platform-netbsd.md` |
| `70-verification.md` | 70 | Post-change negotiated-algorithm verification role (openssl s_client, ssh -Q/-v, testssl.sh, swanctl); consolidated per-host results | 00, 10 | `roles/verify/`, `playbooks/verify.yml`, `scripts/pqc-report.sh`, `molecule/shared/testinfra/`, `docs/verification.md` |
| `80-containment.md` | 80 | Isolation/documentation of non-upgradable crypto: exception registry, weak-crypto detection, segmentation guidance | 00 | `roles/contain/`, `playbooks/contain.yml`, `scripts/detect-weak-crypto.sh`, `docs/containment.md` |
| `90-collection-packaging.md` | 90 | `fluxcapacitor.pqc` collection scaffold, `site.yml` orchestration, example inventory, `ansible.cfg`, CI skeleton, `CONTRIBUTING.md` | 00, 10–80 | `collections/ansible_collections/fluxcapacitor/pqc/`, `playbooks/site.yml`, `inventory/localhost`, `ansible.cfg`, `.github/workflows/`, `CONTRIBUTING.md` |

## Requirements

1. **Dependency graph.** Each prompt declares its minimal `depends_on` in
   front matter (see table). The *recommended generation order* is stricter
   than the declared minimum, because later prompts consume interfaces the
   earlier ones define:

   ```
   00-shared-context  (prepend to every prompt below)
        |
        v
   10-inventory ───────────────┐   inventory JSON schema + fact patterns
        |                      |   consumed by platforms & verify
        +--> 20-tls            |
        +--> 30-ssh  (parallel-safe)
        +--> 40-vpn            |
        +--> 50-pki            |
        |                      |
        v                      v
   60-rhel-family / 61-ubuntu-debian /
   62-suse / 63-freebsd / 64-netbsd
        |          (platform roles specialize the domain roles
        |           and emit pqc_platform_facts / pqc_surfaces[])
        v
   70-verification   (consumes platform facts + domain findings)
        |
        v
   80-containment    (consumes pqc_*_findings across domains)
        |
        v
   90-collection-packaging   (last — wires everything together)
   ```

   Roles exchange state through registered `pqc_*` facts rather than direct
   coupling: domain roles expose `pqc_<domain>_findings` /
   `pqc_<domain>_capable`, platform roles expose `pqc_platform_facts`,
   `pqc_status`, and `pqc_surfaces[]`, and every role merges its results into
   `pqc_verify_results` (per `00-shared-context.md` rule 12) so the
   consolidated report in 90 can harvest either interface.

2. **Prompt-to-artifact fidelity.** A prompt is "done" only when every path in
   its `delivers:` front-matter list exists and its Acceptance criteria pass.
3. **Facts come from the digest.** Algorithm names, version floors, config
   syntax, and deadlines in generated code, comments, and docs must match
   `docs/pqc-research-digest.md`. If upstream reality has since changed, cite
   the newer primary source in a comment/doc note — never silently contradict
   the digest.
4. **AGENTS.md rules are inherited.** Generated content must satisfy every
   non-negotiable in `AGENTS.md` (staged SSH, hybrid-by-default, idempotency,
   detect-before-configure with skip-not-fail unless `pqc_strict`, backups +
   rollback handlers, negotiated-algorithm verification, `pqc_` var prefix,
   standard tag set, `fluxcapacitor.pqc` collection path).
5. **Prompts stay in sync with artifacts.** If a generated interface changes
   (variable name, registered fact, report schema), update the prompt that
   produced it so the set remains regenerable.
6. **Secrets are never generated.** Prompts must never instruct committing
   keys, certs, or credentials; private material is vaulted or prompted
   (AGENTS.md rule 8).

## Acceptance criteria

Acceptance conventions — these repo-wide gates apply to every prompt's
output, in addition to each file's own Acceptance criteria:

- `yamllint` and `ansible-lint` clean on all generated YAML.
- Every role carries `meta/main.yml`, `defaults/main.yml`, a `molecule/`
  scenario, and a README with a **Rollback** section.
- `molecule test` passes per role where a Docker-capable matrix exists.
- Second run of any playbook produces zero changes (idempotency).
- `--check --diff` mode is supported and safe.
- Post-change assertions verify **negotiated** algorithms
  (`openssl s_client -groups X25519MLKEM768`, `ssh -Q kex`, `ssh -v` kex line,
  `swanctl --list-sas`), not merely config-file contents.
- Skip-with-warning (not failure) when a capability is absent — unless the
  operator sets `pqc_strict: true`.

## Out of scope

- The prompt set itself is not runnable tooling; it generates artifacts.
- No target infrastructure, credentials, or secrets live here — Molecule
  containers and operator-provided inventories are the test substrate.
- Deep treatment of domains tracked but not yet deployable (FN-DSA/FIPS 206,
  HQC/FIPS 207, composite-cert production deployment, PQ DNSSEC) — these are
  noted as watch items in the digest and handled at most as opt-in
  `pqc_experimental` paths.
