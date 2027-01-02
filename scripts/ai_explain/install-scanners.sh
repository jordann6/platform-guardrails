#!/usr/bin/env bash
# Install the scanners at the versions tf-ci.yml uses. ai-explain.test.py fails if the
# versions or checksums here drift from that file.
set -euo pipefail

python3 -m pip install --quiet checkov==3.4.3

fetch() { # NAME URL SHA256
	curl -sSfL -o "$RUNNER_TEMP/$1.tgz" "$2"
	echo "$3  $RUNNER_TEMP/$1.tgz" | sha256sum --check --strict
	sudo tar -xzf "$RUNNER_TEMP/$1.tgz" -C /usr/local/bin "$1"
}

TRIVY=0.70.0
fetch trivy "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY}/trivy_${TRIVY}_Linux-64bit.tar.gz" \
	8b4376d5d6befe5c24d503f10ff136d9e0c49f9127a4279fd110b727929a5aa9
CONFTEST=0.56.0
fetch conftest "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST}/conftest_${CONFTEST}_Linux_x86_64.tar.gz" \
	620f41640d63bbde1646a108ce2816ba54c980466ceebb7e754dda2d508e8cd5
