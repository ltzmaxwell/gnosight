#!/usr/bin/env bash
set -euo pipefail

# Deploy GnoSight native realms to gnoland-1 (or any gno.land testnet).
# Usage:
#   DRY_RUN=1 KEY_NAME=maxwell ./scripts/deploy-contracts.sh
#   CHAIN_ID=gnoland-1 REMOTE=https://rpc.gno.land:443 KEY_NAME=maxwell ./scripts/deploy-contracts.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GNOKEY="${GNOKEY:-$(command -v gnokey 2>/dev/null || echo "${HOME}/go/bin/gnokey")}"
CHAIN_ID="${CHAIN_ID:-gnoland-1}"
REMOTE="${REMOTE:-https://rpc.gno.land:443}"
KEY_NAME="${KEY_NAME:-maxwell}"
GAS_FEE="${GAS_FEE:-1000000ugnot}"
GAS_WANTED="${GAS_WANTED:-12000000}"
DEPOSIT="${DEPOSIT:-}"
DRY_RUN="${DRY_RUN:-0}"

PACKAGES=(
  "gno.land/r/ltzmaxwell/gnosight/registry|${ROOT_DIR}/contracts/examples/gno.land/r/ltzmaxwell/gnosight/registry"
  "gno.land/r/ltzmaxwell/gnosight/bounties|${ROOT_DIR}/contracts/examples/gno.land/r/ltzmaxwell/gnosight/bounties"
)

echo "==> GnoSight Contract Deployment"
echo "    Chain ID : ${CHAIN_ID}"
echo "    Remote   : ${REMOTE}"
echo "    Key Name : ${KEY_NAME}"
echo "    Dry Run  : ${DRY_RUN}"
echo ""

for entry in "${PACKAGES[@]}"; do
  pkg_path="${entry%%|*}"
  pkg_dir="${entry##*|}"

  if [[ ! -d "${pkg_dir}" ]]; then
    echo "ERROR: package directory not found: ${pkg_dir}" >&2
    exit 1
  fi

  cmd=(
    "${GNOKEY}" maketx addpkg
    --pkgpath "${pkg_path}"
    --pkgdir "${pkg_dir}"
    --gas-fee "${GAS_FEE}"
    --gas-wanted "${GAS_WANTED}"
    --chainid "${CHAIN_ID}"
    --remote "${REMOTE}"
    --broadcast
  )
  if [[ -n "${DEPOSIT}" ]]; then
    cmd+=(--deposit "${DEPOSIT}")
  fi
  cmd+=("${KEY_NAME}")

  echo "--> Deploying ${pkg_path}"
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '    [DRY_RUN] %q' "${cmd[0]}"
    for arg in "${cmd[@]:1}"; do
      printf ' %q' "${arg}"
    done
    printf '\n'
  else
    "${cmd[@]}"
  fi
done

echo ""
echo "==> Done."
