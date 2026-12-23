# The sandbox every agent runs in. Built by ./setup.sh as agentbox-sandbox:1.
# The base image is pinned by digest so every machine gets the same sandbox.
FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

# python3 is the only addition: policies commonly allow it, and fsops.py needs it.
# No network tools (curl, wget, nc) are installed. python3 and the base image's
# perl can still open sockets: the real control is --network none.
# Build-time only: keeps tzdata from printing a question nobody can answer.
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*

COPY run-tool fsops.py /opt/agentbox/
RUN chmod 0755 /opt/agentbox/run-tool && chmod 0644 /opt/agentbox/fsops.py

WORKDIR /workspace
