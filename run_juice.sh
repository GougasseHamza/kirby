#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ROOT_DIR}/.env.webhunter"
TARGET_FILE="${1:-${ROOT_DIR}/webhunter/config/juice_shop.yml}"
LIMITS_FILE="${ROOT_DIR}/webhunter/config/resource_limits.yml"
OUTPUT_FILE="${ROOT_DIR}/reports/juice_shop_report.md"

if [[ -f "${ENV_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
fi

export WEBHUNTER_LLM_BASE_URL="${WEBHUNTER_LLM_BASE_URL:-https://api.openai.com/v1}"
export WEBHUNTER_LLM_MODEL="${WEBHUNTER_LLM_MODEL:-}"
export WEBHUNTER_LLM_API_KEY="${WEBHUNTER_LLM_API_KEY:-}"
export WEBHUNTER_LLM_TIMEOUT="${WEBHUNTER_LLM_TIMEOUT:-60}"

mkdir -p "${ROOT_DIR}/reports"

python -m webhunter.coordinator.main \
  --target "${TARGET_FILE}" \
  --limits "${LIMITS_FILE}" \
  --output "${OUTPUT_FILE}" \
  --log-level "${LOG_LEVEL:-INFO}"
