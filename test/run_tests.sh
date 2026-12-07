#!/usr/bin/env bash
# Thin project-level E2E test shim forwarding to the shared DevOps engine (devops/diags/e2e).
#
# Resolves devops/diags/e2e via (first match):
#   1. $DEVOPS_HOME/diags/e2e
#   2. <repo>/.devops/diags/e2e
#   3. <repo>/../../private/devops/diags/e2e
#   4. <repo>/../devops/diags/e2e

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

resolve_devops_e2e() {
    local candidates=(
        "${DEVOPS_HOME:+${DEVOPS_HOME}/diags/e2e}"
        "${REPO_ROOT}/.devops/diags/e2e"
        "${REPO_ROOT}/../../private/devops/diags/e2e"
        "${REPO_ROOT}/../devops/diags/e2e"
    )
    local dir
    for dir in "${candidates[@]}"; do
        if [[ -n "${dir}" && -f "${dir}/run_tests.sh" ]]; then
            (cd "${dir}" && pwd)
            return 0
        fi
    done
    return 1
}

if ! E2E_ENGINE="$(resolve_devops_e2e)"; then
    cat >&2 <<'ERR'
ERROR: Unable to locate devops/diags/e2e/run_tests.sh.
Set DEVOPS_HOME or clone https://github.com/edsilegxrepo/devops next to the workspace.
ERR
    exit 1
fi

exec "${E2E_ENGINE}/run_tests.sh" --repo "${REPO_ROOT}" "$@"
