# Self-hosted runner requirements

The `e2e-vagrant.yml` pipeline (and only that pipeline) requires a
self-hosted runner. Everything else (`ci.yml`, `molecule.yml`,
`release.yml`) runs on `ubuntu-latest` GitHub-hosted runners.

## Labels

The workflow targets:

```yaml
runs-on: [self-hosted, libvirt]
```

Register the runner with at least the labels `self-hosted` (implicit)
and `libvirt`. An additional `vagrant` label is recommended if the host
also serves other workloads — adding it to `runs-on` narrows placement.

## Host prerequisites

One Linux host (bare metal or a VM with nested virtualization enabled):

| Requirement | Why |
|---|---|
| KVM-capable CPU (`/dev/kvm` present) | libvirt guests need hardware virt |
| libvirt + qemu/kvm (`virsh` works as the runner user) | VM hypervisor |
| vagrant + `vagrant-libvirt` plugin | VM lifecycle (`vagrant plugin install vagrant-libvirt`) |
| libvirt storage pool `pqc` | `virsh pool-define-as pqc dir --type dir --target <dir>` then `pool-build`/`pool-start`/`pool-autostart` |
| libvirt network `vagrantnet` | shared management network the Vagrantfiles reference (`lv.management_network_name`) |
| python3 + python3-venv | the workflow builds `.venv` — `run-site.sh` execs `../../.venv/bin/ansible-playbook`, that path is a contract |
| git | actions/checkout |
| ~16 GB free RAM for fully parallel runs | 7 VMs × 2 GB + hypervisor overhead; `max-parallel: 4` in the workflow caps it at ~8 GB + overhead |

The runner service user must be able to run `virsh`/`vagrant`
(libvirt group membership or passwordless access to the libvirt
system socket — `unix_sock_group`/`unix_sock_rw_perms` in
`libvirtd.conf`, or polkit rules).

## Vagrant boxes

Cloud boxes resolve automatically on first `vagrant up`
(`alvistack/ubuntu-24.04`, `debian/trixie64`, `almalinux/9`,
`opensuse/Leap-15.6.x86_64`, `generic/freebsd14`, `generic/netbsd9`).

The one exception is **`local/netbsd10`** — no NetBSD 10 libvirt box
exists on Vagrant Cloud. Build and add it on the runner once:

```sh
vagrant box add local/netbsd10 /path/to/netbsd10-libvirt.box
```

The full build procedure is in `tests/vagrant/README.md` ("Building
local/netbsd10"). If the runner lacks the box, the `netbsd10` leg fails
fast at `vagrant up` — that's an honest failure, not a false positive.
Drop `netbsd10` from the matrix if you don't want to maintain the box.

NetBSD guests additionally need `python312` via pkgin before Ansible
can manage them; the workflow does this itself between `vagrant up`
and `run-site.sh`.

## Security notes

- Self-hosted runners on a **public** repo are dangerous — a fork PR
  could run arbitrary code on your hypervisor host. Keep the repo
  private, or restrict the runner to this repository only
  (Settings → Actions → Runners) and require approval for fork PRs.
- The runner user can control all VMs on the host's `vagrantnet`
  network. Dedicate the host or accept that blast radius.
- `e2e-vagrant.yml` is `workflow_dispatch`-only, so nothing runs there
  unless a maintainer triggers it — the runner can sit idle otherwise.

## Verifying the runner

After registration, trigger `e2e-vagrant` manually (Actions →
e2e-vagrant → Run workflow). The `ubuntu2404` leg is the fastest smoke
test; use the `extra_args` input with `--check --diff` for a cheap
dry run, or `keep_vms: true` to leave a VM up for debugging.

## Docker bridge DNS (self-hosted runner quirk)

If a self-hosted runner also serves the `molecule.yml` `docker` job:
check that containers on the default bridge can resolve DNS. This repo's
runner host uses a LAN resolver (`192.168.1.184` in `/etc/resolv.conf`)
that does not answer queries from docker's NAT subnets — containers get
that resolver copied into `/etc/resolv.conf` and every lookup times out,
while outbound TCP/UDP to the internet works fine. Symptoms: `docker
build` `RUN apt-get` steps die with "Temporary failure resolving", and
converge-time `apt`/`package` tasks hang then fail.

Verified 2026-12-06: public resolvers (`--dns 8.8.8.8` / `1.1.1.1`)
resolve correctly from bridge containers on this host. Fixes, in order
of preference:

- Add `dns_servers:` to molecule platform entries (per-platform key in
  the docker driver) — no daemon restart needed. Don't commit
  host-specific resolvers; keep them local or parameterize.
- Or set `"dns": [...]` in `/etc/docker/daemon.json` — affects every
  container and requires a daemon restart (bounces all running
  containers).
- `network_mode: host` also bypasses it, but breaks multi-platform
  scenarios (containers share host ports).
