#!/bin/sh
# run-in-guest.sh <el8|el9|el10> [command]
# Copy the current worktree into an EL VM, bootstrap an in-guest ansible
# controller venv with Python 3.12, generate a local inventory using the
# newest managed-node-safe interpreter, then run COMMAND inside the repo.
# Default command is the documented check-mode smoke gate.
set -eu

cd "$(dirname "$0")"
m="${1:-}"
if [ $# -gt 0 ]; then shift; fi
cmd="${*:-./scripts/run-playbooks.sh site --check}"

case "$m" in
    el8)  controller_pkg="python3.12 python3.12-pip"; target_py=/usr/bin/python3.9 ;;
    el9)  controller_pkg="python3.12 python3.12-pip"; target_py=/usr/bin/python3.9 ;;
    el10) controller_pkg="python3.12 python3.12-pip"; target_py=/usr/bin/python3.12 ;;
    *) echo "usage: $0 <el8|el9|el10> [command]" >&2; exit 2 ;;
esac

dir="machines/$m"
[ -d "$dir" ] || { echo "unknown machine $m" >&2; exit 2; }
(cd "$dir" && vagrant status | grep -q 'running' || vagrant up)
./bootstrap-interpreters.sh "$m"

repo_root=$(cd ../.. && pwd)
archive=$(mktemp /tmp/pqc-repo-"$m".XXXXXX.tgz)
trap 'rm -f "$archive"' EXIT HUP INT TERM

tar -C "$repo_root" \
    --exclude='./.git' \
    --exclude='./.venv' \
    --exclude='./.ansible' \
    --exclude='./.pytest_cache' \
    --exclude='./reports' \
    --exclude='./tests/vagrant/machines/*/.vagrant' \
    -czf "$archive" .

(cd "$dir" && vagrant upload "$archive" /tmp/pqc-repo.tgz default)

# Build the guest-side command as a here-doc so host shell quoting never
# corrupts the operator-supplied COMMAND. The guest extracts into a fixed
# disposable path owned by the vagrant test harness.
cmd64=$(printf '%s' "$cmd" | base64 | tr -d '\n')

guest_cmd=$(cat <<EOF2
set -eu
rm -rf /home/vagrant/pqc-migration-playbooks
mkdir -p /home/vagrant/pqc-migration-playbooks
tar -xzf /tmp/pqc-repo.tgz -C /home/vagrant/pqc-migration-playbooks
cd /home/vagrant/pqc-migration-playbooks
if ! command -v python3.12 >/dev/null 2>&1; then
    sudo dnf install -y $controller_pkg
fi
if [ ! -x /usr/bin/python3.9 ] && [ '$m' = el8 ]; then
    sudo dnf install -y python39
fi
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --disable-pip-version-check --upgrade pip
python -m pip install --disable-pip-version-check -r requirements-dev.txt
ansible-galaxy collection install -r requirements.yml
cat > inventory/vagrant-local.ini <<'EOF3'
[local]
localhost ansible_connection=local ansible_become=true ansible_become_method=sudo ansible_python_interpreter=$target_py
EOF3
export PQC_INVENTORY=inventory/vagrant-local.ini
printf '%s\n' "== in-guest controller =="
python --version
ansible --version | sed -n '1,4p'
printf '%s\n' "== managed-node interpreter =="
$target_py --version
printf '%s\n' "== running: $cmd =="
printf '%s' '$cmd64' | base64 -d > /tmp/pqc-command.sh
exec sh /tmp/pqc-command.sh
EOF2
)

(cd "$dir" && vagrant ssh -c "$guest_cmd")
