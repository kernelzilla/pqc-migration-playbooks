#!/bin/sh
# provision-el-daemons.sh <el8|el9|el10>
# Upload and run the EL daemon fixture inside one Vagrant target.
set -eu
cd "$(dirname "$0")"
m="${1:-}"
case "$m" in
    el8|el9|el10) ;;
    *) echo "usage: $0 <el8|el9|el10>" >&2; exit 2 ;;
esac
dir="machines/$m"
[ -d "$dir" ] || { echo "unknown machine $m" >&2; exit 2; }
(cd "$dir" && vagrant status | grep -q 'running' || vagrant up)
(cd "$dir" && vagrant upload ../../el-daemon-fixture.sh /tmp/pqc-el-daemon-fixture.sh default)
(cd "$dir" && vagrant ssh -c 'sudo sh /tmp/pqc-el-daemon-fixture.sh')
