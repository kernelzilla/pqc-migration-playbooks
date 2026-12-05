---
name: 30-ssh
order: 30
depends_on: [00-shared-context]
delivers: [roles/ssh/, playbooks/ssh.yml, scripts/verify-ssh.sh]
---
# SSH post-quantum key exchange (mlkem768x25519-sha256)

## Objective

Build the repo's SSH capability: bring every target's OpenSSH to a
post-quantum-hybrid KEX preference — `mlkem768x25519-sha256` where available,
`sntrup761x25519-sha512` as the floor — without ever stranding the operator.
Changes are staged via sshd_config.d drop-ins, gated on `sshd -t`, applied
serially, verified with a fresh connection before narrowing, and reversible
via a rollback handler. Client-side `ssh_config.d` is configured in parallel.

This prompt assumes `00-shared-context.md` is prepended: apply its shared
rules (variable prefix `pqc_`, tags, OS matrix, idempotency, backups,
skip-with-warning) rather than restating them.

## Context and facts

Authoritative source: `docs/pqc-research-digest.md` — read it first. Key
facts for this task:

- **OpenSSH history** (digest §5): sntrup761x25519-sha512 added 8.5 /
  preferred default 9.0; `mlkem768x25519-sha256` added 9.9; **default KEX in
  10.0**; 10.1 adds `WarnWeakCrypto` warnings when a non-PQ KEX negotiates;
  10.6 enables composite host-key signature `ssh-mldsa44-ed25519` by
  default (additive — classical signature fallback is ECDSA-P384;
  standalone Ed25519 is deprecated; PuTTY/git forges don't implement
  composite). OpenSSH's ML-KEM is self-contained — no OpenSSL dependency.
- **Feature-detect, don't just version-parse**: RHEL 9.8's OpenSSH 8.7p1
  carries an mlkem backport (RHBA-2026:18629), and SLES 15 SP7's 9.6p1
  gains `mlkem768x25519` via a crypto-policies update (SUSE-RU-2026:4110-1).
  Detect supported KEXs via `ssh -Q kex` and effective server config via
  `sshd -T | grep -i kexalgorithms`; treat version as secondary evidence.
- **Stale pinned lists silently kill PQC** (digest §7.1): copied hardening
  lines like `KexAlgorithms curve25519-sha256,diffie-hellman-...` or
  `HostKeyAlgorithms ssh-rsa,...` override the PQ defaults. On OpenSSH
  ≥10.0 the correct action is usually REMOVAL of stale pins, not adding new
  ones. Match/blockinfile must handle OpenSSH's first-obtained-value-wins
  semantics (the FIRST value obtained for a keyword always wins, for every
  keyword, in both sshd_config and ssh_config), so a drop-in must be
  ordered (e.g., `00-*.conf` / `50-*.conf`) ahead of competing directives.
- **Per-distro baseline** (digest §6):
  - Already PQ by default (just remove pins / don't downgrade):
    Ubuntu 25.10+ (10.0p1), 26.04 (10.2p1); Debian 13 (10.0p1), 14 (10.6p2);
    RHEL 10.1+ (9.9p1 — mlkem768x25519 enforced by crypto-policies in all
    policies; RHEL 10.2 adds NIST hybrids). RHEL 10.0 is NOT default-on:
    it needs the `crypto-policies-pq-preview` package + `DEFAULT:TEST-PQ`
    opt-in — treat as `hybrid_present` with a documented policy path;
    SLES 16.0+ (10.0p2); openSUSE Tumbleweed (10.6p2); FreeBSD 14.4+/15
    (10.0p2); NetBSD 11 (10.3/10.6).
  - `hybrid_present` (mlkem768x25519 supported but not preferred):
    FreeBSD 14.3 (9.9p2 — sntrup761 still preferred), RHEL 9.8 (8.7p1 +
    RHBA-2026:18629 backport), SLES 15 SP7 (9.6p1 via SUSE-RU-2026:4110-1).
  - `sntrup_only` (PQ KEX available, no mlkem): Ubuntu 24.04 (9.6p1),
    Debian 12 (9.2p1 — **bookworm-backports has openssh 1:10.0p1** as the
    documented upgrade path), NetBSD 10.x (9.6 — sntrup761 default; pkgsrc
    `security/openssh` 10.5p1 provides mlkem).
  - Below the floor (<8.5, no sntrup761): document upgrade path
    (backports/pkgsrc/pkg per above) or skip-with-warning; never attempt an
    in-place sshd replacement blind on a remote session.
- **Classical key/KEX floor is 384-bit NIST** (digest §7.8): where no PQ
  KEX is possible at all, the fallback floor is `ecdh-sha2-nistp384` —
  not `ecdh-sha2-nistp256` or `curve25519-sha256`-only. Likewise, when
  generating NEW classical host or user keys (PQC signatures aren't
  deployable yet), use **ECDSA NIST P-384** (`ssh-keygen -t ecdsa -b 384`)
  matching upstream's new `ssh-keygen` default — commit
  5b63da24d393ec5f08ec4371e09b692fc86587a8 (Dec 3, 2026) switched the
  default generated key type to ECDSA NIST P-384. **Standalone Ed25519
  is deprecated entirely**: existing Ed25519 host/user keys are flagged
  for rotation to `ecdsa-sha2-nistp384` (never deleted — only flagged;
  replacing a host key changes host identity and needs an out-of-band
  trust update); Ed25519 must not remain the only classical signature
  fallback. Sole exception: composite `ssh-mldsa44-ed25519`. `X25519`
  ECDH is unaffected. Also flag RSA <3072 / nistp256 host keys in
  findings.
- **Never strand the operator** (AGENTS.md rule 1): stage in
  `/etc/ssh/sshd_config.d/` drop-ins; `sshd -t` (and `sshd -T` with
  connection spec where supported) validation gate; keep the current
  session's negotiated KEX in the allowed set; `serial:` execution; verify
  a FRESH connection negotiates a PQ KEX before removing/narrowing
  classical KEXs; rollback handler restores the pre-change backup and
  reloads sshd.
- **Verification** (digest §8): `ssh -Q kex`, `sshd -T | grep kex`,
  `ssh -G host | grep kex` (client effective), `ssh -v host 2>&1 | grep
  'kex: algorithm'`, `ssh -vvv -oKexAlgorithms=mlkem768x25519-sha256 host
  true`; nmap `ssh2-enum-algos` as optional external check.
- **WarnWeakCrypto**: OpenSSH 10.1+ can warn (client+server option) when a
  non-PQ KEX is negotiated — the role must not disable it; document it and
  optionally enable it explicitly on ≥10.1 so admins see downgrade/weak-KEX
  events in logs.

## Deliverables

1. `roles/ssh/` — complete standalone role:
   - `tasks/` with detection (`detect.yml`: OpenSSH version, `ssh -Q kex`,
     `sshd -T`, currently-negotiated KEX of the Ansible session where
     discoverable), server (`server.yml`), client (`client.yml`), audit
     (`audit.yml` for stale pinned lists), and verification tasks.
   - `defaults/main.yml` — all vars below, documented.
   - `handlers/main.yml` — `Reload sshd` gated on `sshd -t`; `Rollback
     sshd` restoring timestamped backup + validate + reload.
   - `templates/` — `00-pqc-kex.conf` (sshd_config.d) and `00-pqc-kex.conf`
     (ssh_config.d) drop-in templates rendering the computed algorithm
     lists.
   - `meta/main.yml`, `molecule/` scenario, `README.md` with `Rollback`
     section and a "what to do if you're locked out" runbook entry.
   - `vars/` keyed on `ansible_distribution`/`-major_version`/`os_family`
     carrying shipped-OpenSSH version + expected capability per the digest
     matrix.
2. `playbooks/ssh.yml` — applies `roles/ssh` with `serial: {{ pqc_ssh_batch_size }}`
   (canonical var from shared-context rule 11; default `1` — safest for
   stranding risk), `any_errors_fatal: true` for safety
   on stranding risk, tags `ssh`, `verify`; pre-flight assertion that the
   control node itself can still reach hosts after a canary (first host)
   converges — implement as a wait/assert loop.
3. `scripts/verify-ssh.sh` — Bash script: given `[user@]host[:port]`,
   prints negotiated KEX via `ssh -v`/`ssh -G`/`sshd -T` as available,
   checks the negotiated algorithm is in the PQ set (mlkem768x25519-sha256
   or sntrup761x25519-sha512), sweeps `ssh -Q kex` to classify server
   offers, optional `--nmap` mode running `nmap --script ssh2-enum-algos`;
   non-zero exit when only classical KEX negotiates; `--strict` requires
   mlkem768x25519-sha256 specifically.

## Requirements

Numbered, testable — the builder must satisfy each:

1. **Detection.** Gather OpenSSH server+client version, the full supported
   KEX list (`ssh -Q kex`), effective server KEX (`sshd -T -C
   user=root,host=<h>,addr=<a>` where supported, else `sshd -T`), and any
   `KexAlgorithms`/`HostKeyAlgorithms`/`Ciphers`/`MACs` pins found in
   sshd_config + all included drop-ins. Register `pqc_ssh_tier` ∈
   `default_pq | hybrid_present | sntrup_only | legacy | unknown`.
2. **Version/capability matrix** (feature-first, version-second):
   - `default_pq` (mlkem768x25519 present AND effective default, typically
     ≥10.0 or 9.9p1+ configured/RHEL-backported): do NOT write a
     KexAlgorithms line; REMOVE/comment stale pinned `KexAlgorithms` /
     `HostKeyAlgorithms` lists that exclude PQ algs (backup + diff + warn).
   - `hybrid_present` (mlkem768x25519 supported but not preferred —
     9.9–9.9x, backported 8.7p1/9.6p1): write drop-in ordering
     `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`
     (retain remaining supported algs after these — never produce a
     three-alg-only list unless `pqc_ssh_strict_list: true`).
   - `sntrup_only` (8.5–<9.9 capability, e.g. Ubuntu 24.04 9.6p1, Debian 12
     9.2p1, NetBSD 10 9.6): ensure `sntrup761x25519-sha512` is enabled and
     first; document the upgrade path (bookworm-backports `openssh
     1:10.0p1`; pkgsrc `security/openssh` 10.5p1 on NetBSD 10; FreeBSD
     `pkg install openssh` or base ≥14.4) and flag
     `pqc_ssh_allow_upgrade` for optional package-channel upgrade
     (default false — package changes are operator-opt-in).
   - `legacy` (<8.5, no sntrup761): skip-with-warning (fail only under
     `pqc_strict`), emit documented upgrade guidance, never weaken the
     existing config.
3. **Drop-in staging.** All server changes go to
   `/etc/ssh/sshd_config.d/00-pqc.conf` (or first-positioned equivalent;
   verify `Include sshd_config.d/*.conf` exists in the main config — on
   platforms lacking it, add the Include at top of sshd_config rather than
   editing stanzas inline). Client changes go to
   `/etc/ssh/ssh_config.d/00-pqc.conf` under the same Include check
   (OpenBSD/NetBSD/FreeBSD base layouts differ — detect path).
4. **Validation gate.** Every sshd config change is followed by `sshd -t`
   (and `sshd -T` semantic check where supported) BEFORE notifying the
   reload handler; on validation failure, restore backup and fail that host
   only.
5. **Session preservation.** Before writing, compute the intersection of
   the proposed KEX list with the currently-negotiated KEX (from
   `ansible_host` session info / `ssh -G` / recorded `SSH_CONNECTION`
   facts); refuse to remove the in-use algorithm unless
   `pqc_ssh_allow_session_break: true`. Keep at least one broadly-supported
   classical KEX (curve25519-sha256 family) in the list unless a
   `pure`-style strict profile is explicitly enabled
   (`pqc_profile: pure`/`pqc_ssh_strict_list: true` — and any profile that
   drops classical KEXs additionally requires `pqc_pure_ack: true` per
   shared-context rule 11).
6. **Serial safety.** Playbook runs `serial` batches with a post-canary
   fresh-connection assert (`ssh -o BatchMode=yes` new TCP connection
   negotiating mlkem768x25519 or sntrup761) before proceeding — implement
   verification of a NEW connection, not reuse of the existing one.
7. **Rollback handler.** `Rollback sshd` restores the timestamped backup of
   all touched files, re-runs `sshd -t`, reloads sshd, and prints recovery
   instructions; document invocation (`--tags rollback` or
   `pqc_ssh_rollback: true` extra-var) in the README.
8. **Client side.** `ssh_config.d` drop-in ordering `KexAlgorithms
   mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256` where
   supported; verify via `ssh -Q kex` (capability) and `ssh -G <host>` /
   `ssh -v` (effective). Never hard-fail a playbook because a client can't
   PQ — warn.
9. **WarnWeakCrypto.** On OpenSSH ≥10.1, leave `WarnWeakCrypto` enabled
   (default) or set it explicitly; never emit `WarnWeakCrypto no`; document
   interpreting the warnings (expected during transition when classical
   clients connect).
10. **Composite signatures (opt-in).** `pqc_ssh_composite_sigs: false` by
    default; when `true` AND OpenSSH ≥10.6, ensure
    `ssh-mldsa44-ed25519` appears in `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms`
    lists additively — `ecdsa-sha2-nistp384`/RSA ≥3072 fallbacks retained
    (most clients incl. PuTTY/git forges don't implement composite); on
    <10.6 warn+skip. No pure `ssh-mldsa-44` pinning — draft status only.
    The composite is the sole sanctioned EdDSA-containing algorithm.
11. **HostKeyAlgorithms audit.** Same stale-pin logic as KexAlgorithms —
    a pinned list missing the P-384/PQ signature algorithms (e.g.
    rsa-only or ed25519-only hardening remnants) must be flagged; never
    remove the host's existing host key files, but flag standalone
    Ed25519 host keys for rotation to `ecdsa-sha2-nistp384` and ensure an
    `ecdsa-sha2-nistp384` host key exists alongside (`ssh-keygen -t
    ecdsa -b 384`, per upstream commit 5b63da24's new default).
12. **Opt-in Ed25519 algorithm stripping.** `pqc_ssh_strip_ed25519:
    false` by default; when `true`, remove `ssh-ed25519` and
    `sk-ssh-ed25519@openssh.com` from every generated
    `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` list — but ONLY after
    asserting `ecdsa-sha2-nistp384` (or `ssh-mldsa44-ed25519` when
    composite is enabled) remains in the list. Never strip the last
    classical algorithm a relying client needs: warn loudly that
    Ed25519-only clients will fail auth, apply `serial: 1` with the
    same fresh-connection gate as KEX changes, and note that stripping
    affects *algorithm negotiation only* — `authorized_keys` files and
    host key files are never modified or deleted.
13. **Idempotency & check mode.** Detection tasks `changed_when: false`;
    template renders stable; `--check` reports what WOULD change including
    the exact KexAlgorithms line; no restarts in check mode.
14. **nmap optional check.** When `pqc_ssh_nmap_verify: true` and nmap is
    installed on the control node, run `nmap --script ssh2-enum-algos -p
    <port> <host>` post-change and assert a PQ KEX appears in output;
    degrade to skip when nmap absent.
15. **Toggles, dry-run, and result registration.** The role is a no-op when
    `pqc_enabled: false` or `pqc_ssh_enabled: false` (canonical gates per
    shared-context rule 11); honors `pqc_dry_run` (detect/report only —
    audits and diffs produced, zero changes applied); and registers
    `pqc_verify_results.ssh` (detected `pqc_ssh_tier`, effective KEX order,
    negotiated-KEX evidence) plus `pqc_ssh_findings`/`pqc_ssh_capable` per
    shared-context rule 12.

## Acceptance criteria

- `ansible-lint`/`yamllint` clean; molecule scenario converges twice
  idempotently on a Debian 13 and an Ubuntu 24.04 (or equivalent
  sntrup_only) instance.
- On a ≥10.0 host with a pre-seeded `KexAlgorithms curve25519-sha256` pin:
  the pin is removed, `sshd -T` shows mlkem768x25519-sha256 first, a fresh
  `ssh -v` negotiates `kex: algorithm: mlkem768x25519-sha256`, and
  `scripts/verify-ssh.sh host` exits 0.
- On a sntrup_only host: drop-in renders with sntrup761x25519-sha512 first,
  session is never broken (simulated by asserting the keep-classical rule),
  upgrade path is documented in role output.
- Validation-failure injection (template forced invalid in a test) triggers
  backup restore and fails only that host.
- `pqc_ssh_composite_sigs: true` on <10.6 warns and skips; on ≥10.6 it adds
  `ssh-mldsa44-ed25519` additively and `ecdsa-sha2-nistp384` still
  negotiates as the classical signature fallback.
- `pqc_ssh_strip_ed25519: true` produces lists without `ssh-ed25519`/
  `sk-ssh-ed25519@openssh.com` while keeping `ecdsa-sha2-nistp384`; with
  default `false` the algorithm lists are unchanged (only findings).
- Rollback path executes cleanly via documented invocation.

## Out of scope

- Building/packaging OpenSSH from source; the role documents and may
  enable a documented package channel (backports/pkgsrc/pkg) only when
  `pqc_ssh_allow_upgrade: true`.
- Certificate authorities, SSH certs, FIDO/hardware keys, MFA.
- Altering sshd Match blocks' semantics beyond flagging dangerous pins;
  don't rewrite unrelated hardening (Ciphers/MACs already symmetric-safe).
- SSHFP/DNS, Ansible connection-plugin tuning.
- Non-OpenSSH SSH daemons (Dropbear, etc.) — document detection-only.
