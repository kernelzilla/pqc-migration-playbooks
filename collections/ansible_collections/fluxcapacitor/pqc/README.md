# fluxcapacitor.pqc

Ansible collection that converts hosts to post-quantum cryptography
by default, non-disruptively — Ubuntu, Debian, RHEL/EL, SLES/openSUSE,
FreeBSD, NetBSD. Hybrid key exchange first (`X25519MLKEM768` for TLS,
`mlkem768x25519-sha256` for SSH), pure-PQ profiles for CNSA-2.0
end-state, classical floor of P-384/AES-256-GCM/SHA-384 where no PQ
path exists.

## Layout

**Authoritative role sources live in the repo top-level `roles/`
tree** and are consumed via `roles_path` (see `ansible.cfg`). The
`roles/` directory inside this collection contains thin meta stubs so
FQCN references (`fluxcapacitor.pqc.<role>`) resolve and the tarball
builds; apply roles as plain `roles: [tls]` from the repo — the
orchestration surface is `playbooks/site.yml`.

| phase | role | playbook |
|---|---|---|
| inventory | `inventory` | `playbooks/inventory.yml` |
| policy | `platform_{rhel,debian,suse,freebsd,netbsd}` | `playbooks/platform.yml` |
| TLS | `tls` | `playbooks/tls.yml` |
| SSH | `ssh` | `playbooks/ssh.yml` |
| VPN | `vpn` | `playbooks/vpn.yml` |
| PKI | `pki` | `playbooks/pki.yml` |
| verify | `verify` | `playbooks/verify.yml` |
| contain | `contain` | `playbooks/contain.yml` |

`playbooks/site.yml` runs the full pipeline with batch controls.

## Install

```sh
cd collections/ansible_collections/fluxcapacitor/pqc
ansible-galaxy collection build
ansible-galaxy collection install fluxcapacitor-pqc-*.tar.gz
```

## Plugins

`plugins/module_utils/pqc_common.py` + `plugins/filter/pqc_filters.py`
— see `plugins/README.md`.

## Support matrix

Per-distro floor/capability table: `docs/pqc-research-digest.md` §6.
Role READMEs document each role's Rollback procedure.
