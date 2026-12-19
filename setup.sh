#!/usr/bin/env bash
# Installs everything AgentBox needs, then checks that it works.
# Non-interactive and safe to run more than once. After it finishes, AgentBox
# needs no internet access.
set -euo pipefail
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
export DEBIAN_FRONTEND=noninteractive

IMAGE="agentbox-sandbox:1"   # must match IMAGE in src/agentbox/sandbox/docker.py
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  # Without a terminal, `sudo -n` fails at once instead of waiting forever
  # for a password nobody can type.
  if [ -t 0 ]; then SUDO="sudo"; else SUDO="sudo -n"; fi
fi

step() { printf '\n==> %s\n' "$*"; }
die() { printf 'setup.sh: %s\n' "$*" >&2; exit 1; }

step "Checking Python"
command -v python3 >/dev/null || die "python3 is not installed"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
  || die "AgentBox needs Python 3.10 or newer"
if ! python3 -c 'import yaml' 2>/dev/null; then
  step "Installing PyYAML"
  $SUDO apt-get update -q
  $SUDO apt-get install -y -q python3-yaml
fi

step "Checking Docker"
command -v docker >/dev/null || die "Docker is not installed"
DOCKER="docker"
if ! docker info >/dev/null 2>&1; then
  DOCKER="$SUDO docker"   # this user may not be in the docker group yet
  $DOCKER info >/dev/null || die "cannot talk to the Docker daemon"
fi

step "Building the sandbox image $IMAGE"
$DOCKER build --tag "$IMAGE" sandbox_image

chmod +x agentbox setup.sh

step "Self-check"
if docker info >/dev/null 2>&1; then
  out="runs/setup-selfcheck.json"
  ./agentbox run --task examples/basic/task.json --policy examples/basic/policy.yaml --out "$out"
  python3 - "$out" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
if doc["status"] != "completed":
    sys.exit(f"self-check failed: {doc['status']}: {doc['end_reason']}")
print("self-check passed: example task completed in the Docker sandbox")
PY
else
  echo "Skipped: $(id -un) cannot use Docker without sudo. Add the user to the 'docker' group."
fi

step "AgentBox is ready"
