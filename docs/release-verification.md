# Verifying a native release

Motta Guardrails is installed as a **Hermes native plugin** from a Git tree,
not as a Python wheel. The native tree includes the root `plugin.yaml`, Python
entry point, desktop contribution and dashboard manifest, JavaScript and API.
A wheel made from the Python package alone is not an equivalent distribution.

Before deciding a release version, review the merged security changes and
check that `plugin.yaml`, `pyproject.toml` and `dashboard/manifest.json` agree.
Update the changelog and choose the release commit only after the required CI
matrix is green (the upstream `main` job is advisory). Record the exact host
version, commit, workflow URLs, tests and any untested surfaces. Do not label
source-only evidence as proof of protection or catalog approval.

## Prepare the artifact without publishing

From a clean checkout, using Python 3.11+ with PyYAML, create the archive from
an exact committed tree, never the working directory:

```bash
REF=$(git rev-parse HEAD)
python .github/scripts/release_evidence.py --ref "$REF" --out /tmp/guardrails-release
(cd /tmp/guardrails-release && sha256sum -c SHA256SUMS)
```

The verifier checks the expected native files are present and versions agree.
It produces `release-evidence.json`, `SHA256SUMS` and the source archive. The v1.1.2 CI lane uploads this evidence as `guardrails-native-source-evidence` for 14 days; an uploaded archive alone does not certify a passing CI run. Re-run
with `--tag vX.Y.Z` after a reviewed tag is created; the tag must identify the
same commit and match all version declarations. This command neither creates a
tag nor publishes a release. Attach these files to the approved release.

## Verify the native installer

Use a disposable Hermes installation of the supported host version and a fresh
home without provider credentials. Run the following on the published exact
commit, replacing the placeholder with the actual 40-character Git SHA:

```bash
export HERMES_HOME=$(mktemp -d)
REF="<40-character-commit-sha>"
hermes plugins install fabiomotta0311/hermes-guardrails-plugin --ref "$REF"
hermes plugins doctor motta-guardrails --ci
hermes plugins list
```

Review the displayed capabilities and whether the plugin is enabled; do not
bypass the installer's admission or consent gates. Record the installed
revision, verify it matches the selected commit and retain the doctor output.
The v1.1.2 CI lane installs the exact checked-out Git commit in an isolated Hermes home, with telemetry disabled, then checks the installed manifest and runs the doctor outside the checkout. Any failed bootstrap or installation is a required gate failure, not a skipped test. The CI also runs the catalog validator and scripted integration tests; those tests require no real provider credentials. The CLI doctor checks native
loading/registration but is not a desktop UI test, adversarial benchmark or
proof that all host call paths are protected. Record desktop/web UI checks
separately. Do not publish if a required release gate fails.
