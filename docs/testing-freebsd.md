# Testing the FreeBSD role — real strategy

**Docker cannot run FreeBSD.** The `platform_freebsd` molecule
scenario uses the `delegated` driver against a real FreeBSD host or
VM — there is no container image for this platform.

## Test matrix

| Target | How |
|---|---|
| FreeBSD 15.x (default-on path) | Vagrant box `generic/freebsd15` (libvirt/VirtualBox) or a cloud VM; converge + assert-only checks |
| FreeBSD 14.4+ (oqsprovider path) | Vagrant `generic/freebsd14`; assert provider registration + `openssl list -kem-algorithms -provider oqsprovider` |
| FreeBSD 14.3 (KEX pinning) | 14.3 VM; assert the `Include` directive lands and `sshd -T` shows mlkem first |
| ≤14.2 (legacy floor) | optional — containment assertions only |

## Suggested Vagrant usage

```ruby
# Vagrantfile sketch
Vagrant.configure("2") do |c|
  c.vm.box = "generic/freebsd15"
  c.vm.provision "ansible" do |a|
    a.playbook = "playbooks/site.yml"
    a.extra_vars = { pqc_dry_run: false }
  end
end
```

Point molecule's delegated platform at the VM via inventory host vars
(`ansible_host`, `ansible_user=vagrant`, `ansible_python_interpreter`).

## Python interpreter note

FreeBSD base has **no Python** — install `lang/python3` (or the
versioned port) on the target first, and set
`ansible_python_interpreter` accordingly (e.g.
`/usr/local/bin/python3.11`).

## What CI can cover

Lint (`yamllint`, `ansible-lint`), `--syntax-check` of the role's task
files, and the delegated scenario's `syntax`/`dependency` stages run
on Linux CI. Anything requiring a real FreeBSD userland runs on the
Vagrant/VM matrix manually or via a self-hosted FreeBSD runner.
