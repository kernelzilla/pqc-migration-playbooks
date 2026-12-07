#!/bin/sh
# run-site.sh <machine> [extra ansible-playbook args]
# Brings the VM up if needed, regenerates inventory for it, runs site.yml.
set -u
cd "$(dirname "$0")" || exit
m="$1"; shift
dir="machines/$m"
[ -d "$dir" ] || { echo "unknown machine $m (have: $(ls machines | tr '\n' ' '))" >&2; exit 2; }

(cd "$dir" && vagrant status | grep -q 'running' || vagrant up) || exit 1
./bootstrap-interpreters.sh "$m" || exit 1
./gen-inventory.sh "$m" || exit 1
exec ../../.venv/bin/ansible-playbook -i inventory.ini \
    ../../playbooks/site.yml --limit "$m" "$@"
