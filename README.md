# WebHunter

WebHunter is a modular AI security-agent scaffold based on `project.md`.

## Current status

This repository implements an MVP in batches:
- Foundation runtime (config, budgets, base solver, MCP client, HTTP client, script runner)
- Recon pipeline wiring through a coordinator
- Validation/reporting skeleton with reproducible artifacts

## Quickstart

```bash
python -m webhunter.coordinator.main --target webhunter/config/target.yml --limits webhunter/config/resource_limits.yml --output reports/latest.md
```

## Notes

- This codebase is intentionally safe-by-default and runs in dry mode unless explicitly configured otherwise.
- Recon and exploitation modules are structured for extension with real MCP tools.
