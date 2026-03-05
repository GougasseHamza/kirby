#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ROOT_DIR}/.env.kirby"
TARGET_FILE="${1:-${ROOT_DIR}/kirby/config/juice_shop.yml}"
LIMITS_FILE="${ROOT_DIR}/kirby/config/resource_limits.yml"
OUTPUT_FILE="${ROOT_DIR}/reports/juice_shop_report.md"

if [[ -f "${ENV_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
fi

export KIRBY_LLM_BASE_URL="${KIRBY_LLM_BASE_URL:-https://api.openai.com/v1}"
export KIRBY_LLM_MODEL="${KIRBY_LLM_MODEL:-}"
export KIRBY_LLM_API_KEY="${KIRBY_LLM_API_KEY:-}"
export KIRBY_LLM_TIMEOUT="${KIRBY_LLM_TIMEOUT:-60}"

mkdir -p "${ROOT_DIR}/reports"

python -m kirby.coordinator.main \
  --target "${TARGET_FILE}" \
  --limits "${LIMITS_FILE}" \
  --output "${OUTPUT_FILE}" \
  --log-level "${LOG_LEVEL:-INFO}"
