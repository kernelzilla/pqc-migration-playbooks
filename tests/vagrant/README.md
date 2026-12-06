# Vagrant/libvirt integration testing

Real-VM testing of `playbooks/site.yml` across every supported OS family.
The controller is this host; VMs are targets reached over SSH — the same
path an operator would use against a fleet.

## Layout

```
tests/vagrant/
├── gen-inventory.sh      # ssh-config -> inventory.ini for up machines
├── run-site.sh <name>    # up (if needed) + inventory + site.yml --limit
├── inventory.ini         # generated
└── machines/<name>/Vagrantfile   # one isolated .vagrant dir per OS
```

## Machines

| machine    | box                        | OS family        |
|------------|----------------------------|------------------|
| ubuntu2404 | alvistack/ubuntu-24.04     | Debian/Ubuntu    |
| debian13   | debian/trixie64            | Debian           |
| el9        | almalinux/9                | RedHat           |
| suse156    | opensuse/Leap-15.6.x86_64  | Suse             |
| freebsd14  | generic/freebsd14          | FreeBSD          |
| netbsd9    | generic/netbsd9            | NetBSD             |
| netbsd10   | local/netbsd10 (built)     | NetBSD 10.2        |

## Prerequisites

- vagrant + vagrant-libvirt plugin
- libvirt storage pool `pqc` (`virsh pool-define-as pqc dir --target <dir>`)
- libvirt network `vagrantnet` (or edit `lv.management_network_name` in each Vagrantfile)

## Usage

```sh
cd tests/vagrant
./run-site.sh ubuntu2404                 # up + full site.yml run
./run-site.sh freebsd14 --check --diff   # check-mode run
./run-site.sh debian13 --tags ssh        # scoped run
./gen-inventory.sh                       # refresh inventory for all up machines

# destroy when done
cd machines/<name> && vagrant destroy -f
```

NetBSD needs a python3 bootstrap before ansible works:
`vagrant ssh -c "sudo pkgin -y install python312"` (run-site.sh reports if ping fails).

## Notes

- VMs land in the `pqc` libvirt storage pool, 2 CPU / 2 GB each.
- `ansible_become_method=sudo` everywhere; BSD python interpreters are
  pinned in `gen-inventory.sh` (`/usr/local/bin/python3`,
  `/usr/pkg/bin/python3.12`).
- Reports land in `../../reports/conversion/` (repo root `reports/`).

## Building local/netbsd10

No NetBSD-10 libvirt box exists on Vagrant Cloud, so `local/netbsd10`
was built by upgrading generic/netbsd9 in place:

1. `machines/netbsd10-build/` boots `generic/netbsd9` via vagrant.
2. Inside the guest: `mozilla-rootcerts`-equivalent CA wiring
   (`ETCCERTSDIR=/etc/openssl/certs` in
   `/usr/pkg/etc/ca-certificates-dir.conf`, run
   `/usr/pkg/sbin/update-ca-certificates`).
3. Download 10.2 kernel + sets from `cdn.netbsd.org/pub/NetBSD/NetBSD-10.2/amd64/binary/`
   into `/root/nb10` (**not /tmp — it's tmpfs**).
4. `cp /netbsd /netbsd.old; cp nb10/netbsd-GENERIC /netbsd; reboot`.
5. Extract sets (`tar -C / -xpf <set>.tar.xz`), **reboot again**
   (live userland swap kills ssh mid-flight — expected).
6. `etcupdate -a -s /root/nb10/etc.tar.xz -d /`, then the suggested
   `postinstall -s ... fix` set; manually add missing `_dhcpcd`
   user/group; `ssh-keygen -A` (postinstall removed host keys).
7. Repoint `/usr/pkg/etc/pkgin/repositories.conf` to `10.2`,
   `pkgin update && pkgin -y fug`, `pkgin install python312`.
8. Re-add the vagrant insecure keys to `~vagrant/.ssh/authorized_keys`
   (from `~/.vagrant.d/insecure_private_keys/`) so fresh machines can
   bootstrap — vagrant replaces them on first `up`.
9. `vagrant halt`, `qemu-img convert -O qcow2 -c <vol> box.img`,
   tar `metadata.json` + `Vagrantfile` + `box.img` into
   `netbsd10-libvirt.box`, `vagrant box add local/netbsd10 <file>`.

The intermediate artifact lives at `/kvault6/vagrant/netbsd10-box/`.
`machines/netbsd10-build/` is disposable build state.
