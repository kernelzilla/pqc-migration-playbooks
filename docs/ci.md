# CI pipeline

GitHub Actions workflows live under `.github/workflows/`. The pinned
toolchain for every job is `requirements-dev.txt` (single source of
truth — dependabot keeps it fresh).

## Workflow inventory

| Workflow | Trigger | Jobs |
|---|---|---|
| `ci.yml` | push, PR | `lint` (yamllint + ansible-lint), `sanity` (`ansible-test sanity` on py 3.10/3.12/3.13), `unit` (pytest `tests/unit`, hashFiles-gated), `smoke` (`site.yml --check --diff` vs localhost) |
| `molecule.yml` | push, PR | `scenario-syntax` (required, all 12 roles) + `docker` (continue-on-error canary: tls/ssh/verify) |
| `e2e-vagrant.yml` | `workflow_dispatch` only | `site` — full `site.yml` run per VM on a self-hosted libvirt runner; uploads `reports/conversion/*.json` |
| `release.yml` | tag `v*` | build tarball → Galaxy publish (needs `ANSIBLE_GALAXY_API_KEY`) → GitHub Release |

## Reproduce CI locally

With the repo `.venv` active (built per `environment.yaml`, or
`pip install -r requirements-dev.txt`):

```sh
# lint
yamllint .
ansible-lint

# sanity (from inside the collection tree — path layout is mandatory)
cd collections/ansible_collections/kernelzilla/pqc
ansible-test sanity --requirements
cd -

# unit — tests/unit exists (tls daemon-wiring contract); the CI job
# also skips cleanly if the tree is ever absent
python -m pytest tests/unit -v

# smoke (same gate AGENTS.md prescribes)
ansible-galaxy collection install -r requirements.yml
ansible-playbook -i inventory/localhost playbooks/site.yml --check --diff

# molecule syntax coverage (what the required CI leg actually runs)
ANSIBLE_ROLES_PATH=$PWD/roles \
  ansible-playbook --syntax-check roles/<role>/molecule/default/{converge,verify}.yml

# release build check
cd collections/ansible_collections/kernelzilla/pqc
ansible-galaxy collection build
```

## Honest limitations

- **`molecule test` does not run yet** — locally or in CI. Two scaffold
  blockers live in files outside CI's reach: `pre_build_image: true`
  on raw Docker Hub images with no `/sbin/init` (containers die at
  `create`), and 8 roles missing galaxy `role_name`/`namespace` in
  `meta/main.yml` (ansible-compat prerun rejects
  `kernelzilla.pqc.<role>`). The `docker` job legs are
  continue-on-error canaries with FIXMEs in the workflow header —
  they are real runs, not fake green.
- **No BSD molecule coverage** — `platform_freebsd`/`platform_netbsd`
  have `managed: false` placeholder platforms and no docker driver.
  Their coverage is lint + `--check` + the Vagrant pipeline.
- **`unit` coverage is thin** — `tests/unit/` currently holds only the
  tls daemon-wiring contract; the job also runs the collection's own
  `tests/unit/` if one is added.
- **Vagrant e2e is self-hosted only** — see `.github/RUNNERS.md` for
  labels, libvirt setup, and the `local/netbsd10` box requirement.
- **Galaxy publish needs a secret** — set `ANSIBLE_GALAXY_API_KEY`
  (repo or environment secret). Without it the release job still
  builds the tarball and creates the GitHub Release, and logs a
  warning instead of publishing.
- **Tag/version must agree** — `release.yml` fails if tag `vX.Y.Z`
  doesn't equal `version:` in `galaxy.yml`.

## Required checks for branch protection

Recommended required status checks once the repo is hosted:
`lint`, `sanity (3.10)`, `sanity (3.12)`, `sanity (3.13)`, `smoke`,
`scenario-syntax (<role>)` — leave `docker (molecule)` legs
non-required until the FIXMEs are resolved.
