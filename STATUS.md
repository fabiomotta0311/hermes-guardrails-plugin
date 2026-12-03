# Project status

The project is an experimental Hermes plugin prototype. It is not yet a production security product or approved Plugin Catalog entry.

## Verified repository state

- Public GitHub repository, MIT license.
- All 19 original roadmap issues are closed; issue closure records the project implementation work, not production readiness or independent security assurance.
- The plugin currently has a root `__init__.py`, `plugin.yaml`, and Python implementation under `hermes_guardrails/`.
- `hermes plugins validate . --json` and `hermes plugins doctor . --ci` passed locally on Hermes v0.23.5 during review of commit `21e9ca337cc2d15dc5c3c5bf491f9b661d45c678`.
- This checkout adds a small standard-library `unittest` suite and GitHub Actions workflow for tests. The tests cover discovery/registration and basic policy behavior only.
- No catalog approval or release is claimed here.

## Important functional limitations

- The README describes only implemented prototype behavior. There are no `/setup-motta-guardrails` or `/motta-guardrails-test` Hermes commands registered.
- Self-test default target, judge and embedding paths include stubs/heuristics; their output does not establish real guardrail effectiveness.
- Some integration detection, context argument names, cost accounting and enforcement guarantees are best-effort or explicitly unverified in source.
- Audit records can contain message/response text. See [`docs/disclosure.md`](docs/disclosure.md) before using the plugin with sensitive data.

## Validation

```bash
python -m unittest discover -s tests -v
hermes plugins validate . --json
hermes plugins doctor . --ci
```

The Hermes commands need an installed Hermes Agent. Passing these checks proves loadability and registration, not security efficacy or production readiness. Catalog submission requires a separate reviewed pull request to `NousResearch/hermes-agent` pinning an exact commit SHA.
