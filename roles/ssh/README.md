# kernelzilla.pqc — `ssh` role

Staged OpenSSH post-quantum KEX migration: `mlkem768x25519-sha256`
preferred, `sntrup761x25519-sha512` as the PQ floor — **without ever
stranding the operator**.

Changes are staged in `/etc/ssh/sshd_config.d/00-pqc.conf` drop-ins,
gated on `sshd -t`, applied serially, verified with a fresh connection,
and reversible via a rollback handler. Client `ssh_config.d` is
configured in parallel.

**Crypto-policies governed hosts (RHEL-family):** on EL, sshd.service
launches `sshd -D $OPTIONS $CRYPTO_POLICY` where `$CRYPTO_POLICY`
(generated from `/etc/crypto-policies/back-ends/opensshserver.config`)
supplies `-oKexAlgorithms=...` and friends as command-line options.
`-o` args are processed *before* all config files and are
first-match-wins — they shadow every `sshd_config.d` drop-in (`sshd -T`
still shows the drop-in because it only reads config files — that's the
trap). The role detects this (`$CRYPTO_POLICY` in the unit's ExecStart
+ a `-oKexAlgorithms` in the generated backend + the running daemon's
argv) and, instead of a `.pmod` (which EL8's crypto-policies
`key_exchange` map cannot even express for sntrup), prepends its own
`-oKexAlgorithms=<managed list>` into `$OPTIONS` in
`/etc/sysconfig/sshd` — the documented admin env file loaded after the
policy file. Ours is parsed first and wins; all other policy options
still track `update-crypto-policies` live. If a unit has no env var
before `$CRYPTO_POLICY`, a commented snapshot `CRYPTO_POLICY=...`
override is written instead (re-run the role after any
`update-crypto-policies --set`). Applied via `systemctl restart sshd`
guarded on `KillMode=process` (stock RHEL keeps sessions alive); the
composed argv is validated with `sshd -T` against the live policy args
*before* anything is written. Disable with
`pqc_ssh_crypto_policy_manage: false`.

## Capability tiers (feature-first detection)

| Tier | Meaning | Action |
|---|---|---|
| `default_pq` | mlkem768x25519 supported AND effective default (>=10.0, RHEL 9.8/10.1+ policy, FreeBSD 14.4+, NetBSD 11) | **remove** stale `KexAlgorithms`/`HostKeyAlgorithms` pins; never write a list |
| `hybrid_present` | mlkem supported but not preferred (9.9–9.9x, backported 8.7p1/9.6p1, FreeBSD 14.3) | drop-in ordering `mlkem768x25519,sntrup761,curve25519` + remaining supported algs |
| `sntrup_only` | 8.5–<9.9 (Ubuntu 24.04, Debian 12, NetBSD 10) | `sntrup761x25519` first; document upgrade path; `pqc_ssh_allow_upgrade` gates package-channel upgrade |
| `legacy` | <8.5 | skip-with-warning (fail under `pqc_strict`); never weaken existing config |
| `unknown` | could not detect | skip |

Upgrade paths documented: `bookworm-backports openssh 1:10.0p1`,
pkgsrc `security/openssh` 10.5p1 (NetBSD 10), FreeBSD `pkg install
openssh` / base >=14.4, RHEL 9.8 RHBA-2026:18629, SLES SP7
SUSE-RU-2026:4110-1.

## Role variables

| Variable | Default | Meaning |
|---|---|---|
| `pqc_ssh_enabled` | `true` | Domain switch |
| `pqc_ssh_kex_mlkem_first` | mlkem,sntrup761,curve25519 | KEX order for managed lists |
| `pqc_ssh_strict_list` | `false` | Pure PQ-only list — needs `pqc_pure_ack` |
| `pqc_ssh_allow_session_break` | `false` | Permit dropping the in-use KEX |
| `pqc_ssh_allow_upgrade` | `false` | Opt-in package-channel OpenSSH upgrade |
| `pqc_ssh_composite_sigs` | `false` | Additive `ssh-mldsa44-ed25519` (>=10.6) |
| `pqc_ssh_strip_ed25519` | `false` | Remove `ssh-ed25519`/`sk-` from negotiated lists |
| `pqc_ssh_nmap_verify` | `false` | External `ssh2-enum-algos` corroboration |
| `pqc_ssh_warn_weak_crypto` | `true` | Set `WarnWeakCrypto yes` on >=10.1 |
| `pqc_ssh_batch_size` | `1` | Serial batch for the SSH play |
| `pqc_ssh_rollback` | `false` | Invoke the rollback path |
| `pqc_ssh_crypto_policy_manage` | `true` | On crypto-policies governed sshd (EL), prepend `-oKexAlgorithms` via the service env file so the managed list beats `-o` args |
| `pqc_ssh_userkey_audit` | `true` | Audit all users' SSH/GPG keys for weak-256/deprecated types (findings-only, never modifies keys) + stranding analysis vs `sshd -T` |
| `pqc_ssh_userkey_dirs` | `[]` | Extra `.ssh` dirs beyond the standard glob |

## User-key audit + live validation

`userkeys.yml` finds weak-256 (P-256/Ed25519/sk-*) and deprecated
(DSA, RSA<3072) keys in every user's `~/.ssh` (`*.pub`,
`authorized_keys`, unencrypted private keys), reachable ssh-agent
sockets, and per-user GnuPG keyrings — every finding carries the
upgrade target (`ssh-mldsa44-ed25519` on OpenSSH ≥10.6, else
`ecdsa-sha2-nistp384`). Each `authorized_keys` entry is cross-checked
against `sshd -T` effective `PubkeyAcceptedAlgorithms` — the
stranding analysis showing which keys stop authenticating as weak
types are removed. No key is ever modified or deleted.

Live confirmation (never config-file-only): `verify.yml` re-reads
`sshd -T` and runs a loopback `ssh -vv` capturing negotiated KEX +
host-key algorithm; the playbook canary does the same over a fresh
remote connection (`canary_negotiated` findings).

Operator runbook + manual commands: `docs/user-keys.md`;
standalone tool: `scripts/audit-weak-keys.sh`.

## Never strand the operator

- All server changes are drop-ins under `sshd_config.d/`; the role adds
  a top-of-file `Include` on platforms whose stock `sshd_config` lacks
  one (stock FreeBSD/NetBSD ship none — first-obtained-value-wins, so
  top placement gives drop-ins precedence).
- Every mutation notifies `Validate sshd config` → `sshd -t` before a
  reload is even attempted.
- The session-preservation check refuses a proposed KEX list that has
  no broadly-supported classical fallback unless
  `pqc_ssh_allow_session_break`/`pqc_ssh_strict_list` (+`pqc_pure_ack`)
  is set.
- The playbook runs `serial: {{ pqc_ssh_batch_size }}` (default **1**)
  with `any_errors_fatal` and a post-canary fresh-connection assert.

## Lockout runbook

If a fresh SSH connection fails after a change:

1. Keep the existing session open — the current connection's KEX is
   never removed mid-run.
2. From the console or a surviving session:
   `rm /etc/ssh/sshd_config.d/00-pqc.conf && sshd -t && systemctl reload sshd`
   On crypto-policies governed hosts additionally delete the
   `ANSIBLE MANAGED pqc crypto-policy kex` block in
   `/etc/sysconfig/sshd` and `systemctl restart sshd` (a reload keeps
   the stale `-o` argv).
3. Or re-run: `ansible-playbook playbooks/ssh.yml -e pqc_ssh_rollback=true`
   (or `--tags rollback`) — removes managed drop-ins + the env-file
   prepend block, re-validates, reloads/restarts as needed.
4. Per-file timestamped `.bak` backups exist next to every edited file.

## Ed25519 / signatures policy (digest 7.8)

- Standalone `ssh-ed25519` host/user keys are **hard-deprecated**: flagged
  for rotation to `ecdsa-sha2-nistp384`, never deleted (host-key
  rotation changes host identity).
- New classical keys are generated `ssh-keygen -t ecdsa -b 384` —
  matching upstream's Dec-3-2026 `ssh-keygen` default (commit
  `5b63da24d393ec5f08ec4371e09b692fc86587a8`).
- Sole EdDSA-containing exception: composite `ssh-mldsa44-ed25519`
  (OpenSSH >=10.6, opt-in via `pqc_ssh_composite_sigs`), added
  additively with `ecdsa-sha2-nistp384`/`rsa-sha2-*` fallbacks.
- `pqc_ssh_strip_ed25519: true` removes `ssh-ed25519` and
  `sk-ssh-ed25519@openssh.com` from managed algorithm lists only —
  `authorized_keys` and key files are never touched.

## Example

```yaml
- hosts: servers
  serial: 1
  roles:
    - role: kernelzilla.pqc.ssh
```

## License

Apache-2.0
