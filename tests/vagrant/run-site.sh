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
# ansible.cfg lives at the repo root — without ANSIBLE_CONFIG it is not
# read from this cwd, so roles_path/callback_plugins/callbacks_enabled
# (incl. the HTML report) would silently not apply.
ANSIBLE_CONFIG="$(cd ../.. && pwd)/ansible.cfg"
export ANSIBLE_CONFIG
exec ../../.venv/bin/ansible-playbook -i inventory.ini \
    ../../playbooks/site.yml --limit "$m" "$@"
