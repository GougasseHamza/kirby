# WebHunter

WebHunter is a modular Python security-agent framework for scoped web reconnaissance, heuristic vulnerability triage, and markdown report generation.

It is designed as an extensible coordinator + solver system with:
- Discovery-driven attack surface mapping
- Recon and exploitation solver pipelines
- Resource budgets (LLM, HTTP, time, cost)
- Native tools + MCP-backed tool execution
- Evidence and screenshot artifact capture

## What It Does Today

Current implemented pipeline:
1. Load target and budget config
2. Run discovery (`discovery` solver)
3. Build recon/exploitation plans (optionally LLM-guided)
4. Execute recon solvers (`google_dork`, `github`, `shodan`, `subdomain`, `js_analysis`)
5. Execute exploitation solvers (`xss`, `sqli`, `idor`, `ssti`, `ssrf`, `path_traversal`, `upload`, `auth_bypass`, `secret_validation`)
6. Verify + deduplicate findings
7. Generate a markdown report with resource usage and coordination log

## Repository Layout

```text
webhunter/
  coordinator/     # planning, dispatch, aggregation, orchestration
  solvers/         # recon + exploitation solver implementations
  perception/      # HTTP, browser, JS parsing, traffic capture, proxy
  execution/       # tool executor, resource limiting, sandbox helpers
  validation/      # verifier, impact assessor, deduplicator, evidence
  reporting/       # report + screenshot generation
  llm/             # prompt loading/context + OpenAI-compatible client
  mcp/             # MCP client + local fuzzforge MCP server bridge
  knowledge/       # payload patterns, wordlists, dork templates
  config/          # target, limits, MCP server configs
reports/           # generated reports
evidence/          # request/response diff artifacts
screenshots/       # browser capture artifacts
```

## Prerequisites

- Python `>=3.11`
- `pip`
- Optional: Chromium (`chromium` or `chromium-browser`) for browser screenshots

Install:

```bash
python -m pip install -e .
```

## Configuration

### 1. Target config

Edit `webhunter/config/target.yml` (or copy/use `webhunter/config/juice_shop.yml`).

Important fields:
- `target.scope.domains`: in-scope domains (required)
- `target.preferences.base_url`: strongly recommended for local targets
- `target.preferences.priority_vulns` / `skip_vulns`
- `target.preferences.active_http_probing`: enables active request replay/probing
- `target.preferences.browser_capture`: enables screenshot/accessibility artifacts
- `target.preferences.proxy_listener`, `proxy_host`, `proxy_port`

### 2. Resource limits

Adjust `webhunter/config/resource_limits.yml`:
- global: max LLM calls, HTTP requests, wall time, cost
- per_solver: per-solver budgets and no-progress early stop
- per_phase: phase-level knobs currently present in config for planner/runtime evolution

### 3. LLM (optional, for planning/guidance)

Set environment variables (see `run_juice.sh` and `webhunter/llm/openai_compat.py`):
- `WEBHUNTER_LLM_BASE_URL`
- `WEBHUNTER_LLM_MODEL`
- `WEBHUNTER_LLM_API_KEY` (optional if backend does not require auth)
- `WEBHUNTER_LLM_TIMEOUT`
- `WEBHUNTER_LLM_TEMPERATURE` (optional)
- `WEBHUNTER_LLM_REASONING_EFFORT` (optional)

If LLM variables are not set, the system still runs with deterministic local behavior.

## Running

### Generic run

```bash
python -m webhunter.coordinator.main \
  --target webhunter/config/target.yml \
  --limits webhunter/config/resource_limits.yml \
  --output reports/latest.md \
  --log-level INFO
```


```

## Outputs

After a run, expect:
- Report markdown in `reports/` (for example `reports/latest.md`)
- HTTP diff artifacts in `evidence/`
- Optional discovery/finding screenshots in `browser_artifacts/` and `screenshots/`

Report contents include:
- Executive summary and severity breakdown
- Recon intelligence
- Coordination phases and solver ordering
- Findings with reproduction steps and metadata
- Resource usage snapshot (JSON)

## Testing

Run unit tests:

```bash
pytest webhunter/tests/unit
```

Benchmark/integration scaffolds exist under:
- `webhunter/tests/benchmark`
- `webhunter/tests/juice_shop_tests`
- `webhunter/tests/dvwa_tests`
- `webhunter/tests/ctf_challenges`

## Notes

- Use only on systems you are authorized to test.
- Active traffic is controlled by target preferences and resource limits.
- `project.md` contains the broader product/design blueprint; implementation currently reflects an MVP subset.
