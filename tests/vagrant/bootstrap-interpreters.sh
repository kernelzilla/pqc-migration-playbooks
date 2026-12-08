#!/bin/sh
# bootstrap-interpreters.sh <machine>
# Fresh vagrant boxes lack a new-enough python for ansible-core on
# three OSes (see gen-inventory.sh's ansible_python_interpreter pins):
#   freebsd* : box ships python3.9 only — install the `python3`
#              metapackage so /usr/local/bin/python3 exists
#   netbsd*  : no python in base — pkgin install python312
#              (local/netbsd10 already ships it; install is a no-op)
#   suse*    : Leap 15.6's python3 is 3.6 — install python311
#   el8      : AlmaLinux/RHEL 8's platform python is 3.6 — install python39
#              (ansible-core >=2.17 needs a >=3.9 target interpreter)
# Idempotent — safe to re-run; skips unknown machines silently.
set -u
cd "$(dirname "$0")" || exit
m="$1"
dir="machines/$m"
[ -d "$dir" ] || { echo "unknown machine $m" >&2; exit 2; }

run() { (cd "$dir" && vagrant ssh -c "$1") ; }

case "$m" in
    freebsd*)
        run 'sudo pkg install -y python3' ;;
    netbsd*)
        # NetBSD prunes old-release binary repos from the main FTP.
        # If `pkgin update` fails, repoint to the pkgsrc archive for
        # the guest's own osrelease before installing python312.
        run 'sudo pkgin update >/dev/null 2>&1 || {
               major=$(uname -r | cut -d. -f1);
               minor=$(uname -r | cut -d. -f2 | sed "s/[^0-9].*//");
               echo "https://archive.netbsd.org/pub/pkgsrc-archive/packages/NetBSD/\$arch/${major}.${minor}/All" \
                 | sudo tee /usr/pkg/etc/pkgin/repositories.conf;
               sudo pkgin update;
             } && sudo pkgin -y install python312' ;;
    suse*)
        run 'sudo zypper -n install -y python311' ;;
    el8)
        run 'sudo dnf install -y python39' ;;
    *) exit 0 ;;
esac
