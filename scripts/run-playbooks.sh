#!/usr/bin/env bash
# run-playbooks.sh — safe wrapper for the kernelzilla.pqc playbooks.
#
# Resolves the repo root, prefers the repo .venv toolchain, ensures the
# requirements.yml galaxy collections are installed, then execs
# ansible-playbook from the repo root so ansible.cfg (inventory,
# roles_path, collections_path) applies.
#
# Default mode is the documented smoke gate: playbooks/site.yml in
# --check --diff (dry-run). --apply makes real changes — the playbooks
# themselves keep hybrid defaults, staged sshd, and rollback handlers.
#
# Exit codes: 0 = success, 1 = preflight/playbook failure/aborted,
#             2 = usage error.
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$REPO_ROOT"

PLAYBOOK=site
APPLY=0
YES=0
LIST=0
SYNTAX=0
NO_DEPS=0
INVENTORY=${PQC_INVENTORY:-}
LIMIT=""
TAGS=""
SKIP_TAGS=""
EXTRA_VARS=()
EXTRA_ARGS=()
POSITIONAL=()

usage() {
  cat <<'EOF'
run-playbooks.sh — run the PQC migration playbooks (check-mode by default)

  run-playbooks.sh [PLAYBOOK] [--apply] [-y] [options] [-- extra args]

PLAYBOOK  site (default, full pipeline) | inventory | platform | tls |
          ssh | vpn | pki | verify | contain — or a path to a .yml file.

Options:
  --apply          real run (default is --check --diff dry-run)
  -y, --yes        skip the apply-mode confirmation prompt
  --check          force dry-run even if --apply was seen earlier
  -i INVENTORY     override inventory (default: ansible.cfg setting)
  -l LIMIT         --limit host pattern
  -t TAGS          --tags (phases: inventory,policy,tls,ssh,vpn,pki,verify,contain)
  --skip-tags TAGS --skip-tags
  -e VARS          --extra-vars 'k=v ...' (repeatable)
  --syntax         only run --syntax-check on the playbook
  --list           list available playbooks and exit
  --no-deps        skip the requirements.yml collection check
  -v/-vv/-vvv      verbosity (passed through); everything after `--`
                   is passed verbatim to ansible-playbook
  -h, --help       this help

Env: PQC_INVENTORY sets the default -i value.
Examples:
  run-playbooks.sh                      # smoke gate: site.yml --check --diff
  run-playbooks.sh inventory            # dry-run the inventory playbook
  run-playbooks.sh ssh --apply -l web1  # real ssh KEX migration on web1
  run-playbooks.sh site --apply -t tls,verify
EOF
}

while [ $# -gt 0 ]; do
  case $1 in
    --apply)        APPLY=1; shift ;;
    -y|--yes)       YES=1; shift ;;
    --check|--dry-run) APPLY=0; shift ;;
    --list)         LIST=1; shift ;;
    --syntax)       SYNTAX=1; shift ;;
    --no-deps)      NO_DEPS=1; shift ;;
    -i|--inventory) INVENTORY=$2; shift 2 ;;
    -l|--limit)     LIMIT=$2; shift 2 ;;
    -t|--tags)      TAGS=$2; shift 2 ;;
    --skip-tags)    SKIP_TAGS=$2; shift 2 ;;
    -e|--extra-vars) EXTRA_VARS+=("$2"); shift 2 ;;
    -v|-vv|-vvv|-vvvv) EXTRA_ARGS+=("$1"); shift ;;
    -h|--help)      usage; exit 0 ;;
    --)             shift; EXTRA_ARGS+=("$@"); break ;;
    -*)             echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)              POSITIONAL+=("$1"); shift ;;
  esac
done

if [ "$LIST" -eq 1 ]; then
  for f in playbooks/*.yml; do
    printf '%-10s %s\n' "$(basename "$f" .yml)" "$(sed -n '2s/^# *//p' "$f")"
  done
  exit 0
fi

[ "${#POSITIONAL[@]}" -le 1 ] || { echo "unexpected argument: ${POSITIONAL[1]}" >&2; exit 2; }
[ "${#POSITIONAL[@]}" -eq 0 ] || PLAYBOOK=${POSITIONAL[0]}

case $PLAYBOOK in
  */*|*.yml) PB=$PLAYBOOK ;;
  *)         PB="playbooks/${PLAYBOOK}.yml" ;;
esac
[ -f "$PB" ] || { echo "no such playbook: $PB (try --list)" >&2; exit 2; }

# Prefer the repo .venv toolchain; bootstrap it on first run so the
# pinned controller toolchain (requirements-dev.txt) is used rather
# than whatever system ansible happens to be installed (an old EPEL
# ansible silently changes templating behavior). PATH ansible is only
# a last resort: no python>=3.10, failed install, or --no-deps.
if [ -x .venv/bin/ansible-playbook ]; then
  PATH="$REPO_ROOT/.venv/bin:$PATH"
elif [ "$NO_DEPS" -eq 0 ]; then
  VENV_PY=""
  for p in python3.13 python3.12 python3.11 python3; do
    if command -v "$p" >/dev/null 2>&1; then VENV_PY=$p; break; fi
  done
  if [ -n "$VENV_PY" ] && "$VENV_PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "no repo .venv — creating one with $("$VENV_PY" --version 2>&1) (requirements-dev.txt) ..."
    if "$VENV_PY" -m venv .venv &&
       .venv/bin/pip install -q --upgrade pip &&
       .venv/bin/pip install -q -r requirements-dev.txt; then
      PATH="$REPO_ROOT/.venv/bin:$PATH"
    else
      echo "WARNING: .venv bootstrap failed; falling back to PATH ansible." >&2
    fi
  else
    echo "WARNING: no repo .venv and no python>=3.10 to build one; falling back to PATH ansible." >&2
  fi
fi
command -v ansible-playbook >/dev/null 2>&1 || {
  echo "ansible-playbook not found: .venv bootstrap failed/skipped and none on PATH." >&2
  echo "Fix: install python>=3.10 with venv support, or ansible-core>=2.16 on PATH." >&2
  exit 1
}
SYS_AV=$(ansible --version 2>/dev/null | sed -n '1s/.*core \([0-9.]*\).*/\1/p;1s/^ansible \([0-9.]*\).*/\1/p')
case ${SYS_AV:-0} in
  2.1[0-5].*|2.[0-9].*|1.*)
    echo "WARNING: ansible-core $SYS_AV is below the tested >=2.16 floor — use the repo .venv." >&2 ;;
esac

# Galaxy deps (platform_suse needs community.general). One-time check;
# skipped with --no-deps for air-gapped or pre-installed controllers.
if [ "$NO_DEPS" -eq 0 ] && [ -f requirements.yml ]; then
  if ! ansible-galaxy collection list 2>/dev/null | grep -q 'community\.general'; then
    echo "installing galaxy collections from requirements.yml ..."
    ansible-galaxy collection install -r requirements.yml
  fi
fi

if [ "$APPLY" -eq 1 ] && [ "$SYNTAX" -eq 0 ] && [ "$YES" -eq 0 ]; then
  printf 'APPLY mode: %s will make real changes (inventory: %s). Continue? [y/N] ' \
    "$PB" "${INVENTORY:-$(awk -F= '/^inventory/{gsub(/ /,"",$2); print $2}' ansible.cfg)}"
  read -r answer
  case $answer in
    y|Y|yes|YES) ;;
    *) echo "aborted"; exit 1 ;;
  esac
fi

ARGS=("$PB")
[ -z "$INVENTORY" ]  || ARGS+=(-i "$INVENTORY")
[ -z "$LIMIT" ]      || ARGS+=(--limit "$LIMIT")
[ -z "$TAGS" ]       || ARGS+=(--tags "$TAGS")
[ -z "$SKIP_TAGS" ]  || ARGS+=(--skip-tags "$SKIP_TAGS")
for v in "${EXTRA_VARS[@]}"; do ARGS+=(-e "$v"); done
if [ "$SYNTAX" -eq 1 ]; then
  ARGS+=(--syntax-check)
elif [ "$APPLY" -eq 0 ]; then
  ARGS+=(--check --diff)
fi

echo "+ ansible-playbook ${ARGS[*]} ${EXTRA_ARGS[*]:-}"
exec ansible-playbook "${ARGS[@]}" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
