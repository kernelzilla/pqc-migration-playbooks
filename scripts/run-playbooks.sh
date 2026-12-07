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

# Prefer the repo .venv toolchain (environment.yaml builds it); fall
# back to PATH so the script still works on a bare checkout.
if [ -x .venv/bin/ansible-playbook ]; then
  PATH="$REPO_ROOT/.venv/bin:$PATH"
fi
command -v ansible-playbook >/dev/null 2>&1 || {
  echo "ansible-playbook not found: no repo .venv and not on PATH." >&2
  echo "Bootstrap per environment.yaml or: pip install -r requirements-dev.txt" >&2
  exit 1
}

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
