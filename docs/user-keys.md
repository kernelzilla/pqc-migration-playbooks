# Finding and upgrading weak-256 user keys

Adapted from Seth Larson's
[How to find and upgrade 256-bit curve keys](https://sethmlarson.dev/how-to-find-and-upgrade-256-bit-curve-keys)
and its discussion, folded into the playbook audit in
`roles/ssh/tasks/userkeys.yml` and the standalone
`scripts/audit-weak-keys.sh`.

## Context

Two separate concerns apply right now:

- **PQC** — the harvest-now-decrypt-later threat; addressed by PQ key
  *exchange* (`mlkem768x25519-sha256`) which this repo's ssh role
  handles, and PQ *authentication* (`ssh-mldsa44-ed25519`, OpenSSH
  >=10.6) which is still rolling out.
- **Weak 256-bit curves** — P-256, Ed25519, Curve25519. Google rejects
  P-256 root/intermediate CAs after **March 17, 2027** (~25% of web
  traffic; not done lightly). User SSH/PGP keys are similarly
  long-lived credentials: rotate them inside the same ~3-month window.

You can't "upgrade" a key — you generate a new one and retire the old.

## What the playbook does automatically

`ssh` role → `userkeys.yml` (gate: `pqc_ssh_userkey_audit`, default on):

1. Enumerates `/home/*/.ssh`, `/root/.ssh`, `/usr/local/home/*/.ssh`,
   `/var/home/*/.ssh`, `/usr/pkg/home/*/.ssh` (+
   `pqc_ssh_userkey_dirs` extras).
2. `ssh-keygen -lf` every `*.pub` → classifies `weak_256` /
   `deprecated` / `pq_auth` / `classical_floor_ok`.
3. Parses `authorized_keys`/`authorized_keys2` → per-key
   `accepted_now` cross-checked against `sshd -T` **effective**
   `pubkeyacceptedalgorithms` — the stranding analysis (which user keys
   will stop authenticating once weak types are removed).
4. Scans reachable `ssh-agent` sockets (`ssh-add -L`) — loaded keys
   only.
5. Scans per-user GnuPG keyrings (Larson's `gpg -k --keyid-format long`
   + curve-name grep).
6. Scans host keys the same way (audit.yml) — ECDSA-P256/DSA/RSA<3072/
   Ed25519 host keys get `deprecated_hostkey` findings.

Findings-only — **no key is ever modified or deleted** (identities are
operator property; host-key rotation changes host identity and needs
an out-of-band trust update).

## Live validation

- `verify.yml` re-reads `sshd -T` effective `kexalgorithms`,
  `hostkeyalgorithms`, `pubkeyacceptedalgorithms` and runs a loopback
  `ssh -vv 127.0.0.1` capturing the negotiated KEX **and** host-key
  algorithm (KEXINIT completes before auth — no credentials needed).
- The playbook canary (`playbooks/ssh.yml` post_tasks) does the same
  over a fresh remote connection — records `canary_negotiated`
  evidence; warns if a weak-256 host key is in service.
- `scripts/audit-weak-keys.sh` runs the whole audit + live check
  standalone (`--no-live` for audit only).

## Manual detection (Larson's commands)

```sh
# keys loaded in your agent (loaded keys ONLY — misses unloaded files)
ssh-add -L | grep -E '^[^ ]*(nistp256|25519)' | grep -vE '^[^ ]*ml-?dsa'

# filesystem scan (catches keys the agent doesn't know)
find ~/.ssh -type f -name '*.pub' -exec ssh-keygen -lf {} \;

# PGP keys
gpg -k --keyid-format long | \
  grep -E '^(pub|sub|sec|ssb)[#>]? +[^/ ]*(25519|256)' | \
  grep -viE 'ky[0-9]|dil[0-9]|ml-?kem|ml-?dsa'

# host keys (HN: also check /etc/ssh — ssh-keygen -A generates
# deprecated types too)
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
```

## Upgrade path per platform

Check capability first — `ssh -Q key` does NOT list every type:

```sh
ssh -Q key-sig | grep mldsa          # ssh-mldsa44-ed25519 (OpenSSH >=10.6)
ssh -Q kex    | grep -E 'mlkem|sntrup'  # PQ key exchange
ssh -Q HostKeyAlgorithms             # full host-key list
```

Then generate the best available:

```sh
# PQ auth, where supported (OpenSSH >=10.6)
ssh-keygen -t mldsa44-ed25519 -C 'comment'

# CNSA-1.0 classical floor (works everywhere modern)
ssh-keygen -t ecdsa -b 384 -a 100 -C 'comment'

# hardware-key / password-manager stop-gap (Bitwarden, Secure Enclave
# on older iOS, Termius pre-26 support only Ed25519/RSA)
ssh-keygen -t rsa -b 4096 -a 100 -C 'comment'
```

Hardware-key caveat: `ssh-keygen -t ecdsa-sk -b 384` **ignores** `-b`
for `-sk` keys — the token decides the curve. Verify the produced key's
actual type with `ssh-keygen -lf` before trusting it.

## Lifecycle

1. Generate the new key (target above).
2. **Register** it with services/GitHub/hardware slots.
3. **Test** — `ssh -v git@github.com 2>&1 | grep 'kex: algorithm'` and
   an actual login before proceeding.
4. **Retire** — remove the old key from services, the agent
   (`ssh-add -d`), `authorized_keys` entries you control, then the
   filesystem.

Rotation notes:

- Use a key per service (`IdentityFile` + `IdentitiesOnly yes` in
  ssh_config) — public keys are *public* (github.com/\<user\>.keys is
  unauthenticated); reuse lets an observer fingerprint you across
  servers.
- GPG: PQ key formats are unsettled (OpenPGP v6 vs GnuPG v5
  incompatible) — RSA-4096/P-384 subkeys are the interim answer.
- Don't forget KEKs: SOPS/age encrypting-keys are the same class of
  long-lived credential — rotate those too.

## Client-side KEX (already handled by client.yml)

OpenSSH >=8.5 supports `^`-prepend — put PQ first without dropping
defaults (stranding-safe):

```
Host *
    KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512
```

The role's managed drop-in writes an explicit filtered list instead;
both order hybrids first while keeping the classical floor.

## References

- <https://sethmlarson.dev/how-to-find-and-upgrade-256-bit-curve-keys>
- <https://blog.google/security/keeping-https-connections-safe-in-chrome/>
  (P-256 CA deadline: March 17, 2027)
- OpenSSH 10.6 `ssh-mldsa44-ed25519`; IETF draft
  draft-sfluhrer-ssh-mldsa; `ssh-mldsa87-p384` (NSA CNSA-2.0 target) in
  progress upstream.
