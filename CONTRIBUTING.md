# Contributing to kernelzilla.pqc

## Dev setup

Per `environment.yaml`:

```sh
python3 -m venv .venv          # or: uv venv
.venv/bin/pip install -r requirements-dev.txt   # ansible-core>=2.16, molecule, molecule-plugins[docker], ansible-lint, yamllint, pytest-testinfra
```

## Conventions

Mirror `AGENTS.md` — do not diverge:

- `pqc_` variable prefix; tag set `inventory, tls, ssh, vpn, pki,
  policy, verify, contain, pure_pqc`.
- Hybrid by default (`X25519MLKEM768`, `mlkem768x25519-sha256`);
  pure/`cnsa2` opt-in via `pqc_profile` — `pure_pqc`-tagged tasks also
  carry the `never` tag.
- Classical floor P-384/AES-256-GCM/SHA-384/RSA-3072; standalone
  Ed25519 hard-deprecated (composite `ssh-mldsa44-ed25519` excepted).
- Never strand the operator: staged sshd, `sshd -t` validation,
  rollback handlers for sshd/TLS/package changes, `serial: 1` SSH.
- Detect before configure; skip-with-warning not fail unless
  `pqc_strict: true`. Idempotent; `--check`/`--diff` supported;
  `backup: true` on every config write.
- No secrets in the repo — vault or prompt for private material.

## Adding an OS release to the support matrix

1. `docs/pqc-research-digest.md` §6 — research the release's
   OpenSSL/OpenSSH/GnuTLS/liboqs floors; document capability per
   surface and the detection commands used.
2. `playbooks/site.yml` `pqc_support_matrix` + per-release vars file
   in the matching `roles/platform_*/vars/`.
3. Molecule platform entry + role README matrix row.
4. Update the role's capability detection if the release changes a
   baseline (e.g. OpenSSH 10.x present by default).

## Required checks before PR

```sh
yamllint .
ansible-lint
cd collections/ansible_collections/kernelzilla/pqc && ansible-test sanity --requirements && cd -
cd roles/<role> && molecule test         # per touched role
ansible-playbook -i inventory/localhost playbooks/site.yml --check --diff   # smoke gate
ansible-galaxy collection build           # if collection metadata changed
```

## CI

GitHub Actions workflows under `.github/workflows/` mirror the checks
above — see `docs/ci.md` for the inventory and honest limitations
(molecule is a documented canary until scenario blockers are fixed),
and `.github/RUNNERS.md` for the self-hosted libvirt runner that runs
`tests/vagrant/` end-to-end via the dispatch-only `e2e-vagrant.yml`.

## BSD testing

`platform_freebsd`/`platform_netbsd` have **no Docker driver** — no
molecule in CI. Coverage is yamllint/ansible-lint + `site.yml --check`
+ manual Vagrant/VM runs. Document VM results honestly in PRs; do not
claim BSD passes without a real run.

## Commit / PR hygiene

- Atomic commits; reference prompt/spec when changing interfaces.
- Describe *why*, not just *what*; include check-mode output for
  orchestration changes and real negotiated-algorithm evidence
  (`openssl s_client -groups`, `ssh -Q kex`, testssl) for crypto
  changes.
- Execution-environment (ansible-navigator) images are roadmap, not
  yet supported — PRs adding EEs should start with a design note.
