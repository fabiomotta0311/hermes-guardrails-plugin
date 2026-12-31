"""Prepare a native-plugin source archive and verify its release identity.

Requires Python 3.11+, PyYAML and git. Operates only on a committed tree.
This does not publish or tag anything, or claim the plugin has passed CI.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib

import yaml

REQUIRED = (
    "plugin.yaml", "pyproject.toml", "__init__.py", "hermes_guardrails/__init__.py",
    "desktop/plugin.js", "dashboard/manifest.json", "dashboard/plugin_api.py",
    "dashboard/dist/index.js", "LICENSE",
)


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def build(ref: str, output: Path, tag: str | None = None) -> Path:
    sha = git("rev-parse", "--verify", f"{ref}^{{commit}}")
    if not re.fullmatch(r"[0-9a-f]{40}", ref) or ref != sha:
        raise ValueError("--ref must be the full immutable Git commit SHA")
    if tag and git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}") != sha:
        raise ValueError("tag does not identify the selected commit")
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"hermes-guardrails-plugin-{sha}.tar.gz"
    subprocess.run(["git", "archive", "--format=tar.gz", f"--output={archive.resolve()}", sha], check=True)
    with tarfile.open(archive, "r:gz") as source:
        for path in REQUIRED:
            if not source.getmember(path).isfile():
                raise ValueError(f"Missing regular file in native archive: {path}")
        manifest = yaml.safe_load(source.extractfile("plugin.yaml").read())
        project = tomllib.loads(source.extractfile("pyproject.toml").read().decode())["project"]
        dashboard = json.load(source.extractfile("dashboard/manifest.json"))
    version = project["version"]
    if not version or manifest["version"] != version or dashboard["version"] != version:
        raise ValueError("plugin.yaml, pyproject.toml and dashboard/manifest.json versions differ")
    if manifest["name"] != "motta-guardrails" or dashboard["name"] != manifest["name"]:
        raise ValueError("unexpected native plugin identity")
    if tag and tag != f"v{version}":
        raise ValueError("tag must equal v<manifest version>")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = output / "SHA256SUMS"
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    evidence = output / "release-evidence.json"
    evidence.write_text(json.dumps({"name": manifest["name"], "version": version,
                                    "commit": sha, "tag": tag, "archive": archive.name,
                                    "sha256": digest, "requires_hermes": manifest["requires_hermes"]},
                                   indent=2) + "\n", encoding="utf-8")
    print(evidence.read_text(encoding="utf-8"), end="")
    return evidence


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--tag")
    args = parser.parse_args()
    build(args.ref, args.out, args.tag)


if __name__ == "__main__":
    main()
