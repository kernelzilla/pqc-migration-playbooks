#!/bin/sh
# gen-inventory.sh — regenerate tests/vagrant/inventory.ini from running VMs.
# Always scans every machine dir so concurrent runs can't clobber each other:
# content is derived from VM state, not accumulated.
# Usage: ./gen-inventory.sh   (args accepted but ignored)
set -u
cd "$(dirname "$0")" || exit

OUT=inventory.ini
printf '[targets]\n' > "$OUT.new.$$"
for dir in machines/*/; do
    m=$(basename "$dir")
    cfg=$(cd "$dir" && vagrant ssh-config 2>/dev/null) || continue
    host=$(printf '%s\n' "$cfg" | awk '$1=="HostName"{print $2}')
    [ -n "$host" ] || continue
    user=$(printf '%s\n' "$cfg" | awk '$1=="User"{print $2}')
    port=$(printf '%s\n' "$cfg" | awk '$1=="Port"{print $2}')
    key=$(printf '%s\n' "$cfg" | awk '$1=="IdentityFile"{print $2; exit}')
    case "$m" in
        freebsd*) py=ansible_python_interpreter=/usr/local/bin/python3 ;;
        netbsd*)  py=ansible_python_interpreter=/usr/pkg/bin/python3.12 ;;
        suse*)    py=ansible_python_interpreter=/usr/bin/python3.11 ;;  # Leap 15.6 default python3 is 3.6 — too old for ansible-core
        el8)      py=ansible_python_interpreter=/usr/bin/python3.9 ;;   # EL8 platform python is 3.6 — too old for ansible-core >=2.17
        *)        py= ;;
    esac
    # Ephemeral VMs recycle IPs — a rebuilt guest presents a new host
    # key at the same address, which accept-new rejects. Null the
    # known_hosts store instead of prompting.
    printf '%s ansible_host=%s ansible_port=%s ansible_user=%s ansible_ssh_private_key_file=%s ansible_become=true ansible_become_method=sudo ansible_ssh_common_args="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null" %s\n' \
        "$m" "$host" "$port" "$user" "$key" "$py" >> "$OUT.new.$$"
    echo "gen-inventory: $m -> $host:$port"
done
printf '\n[targets:vars]\npqc_dry_run=false\n' >> "$OUT.new.$$"
mv "$OUT.new.$$" "$OUT"
