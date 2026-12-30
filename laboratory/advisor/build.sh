#!/bin/sh
set -eu
cd "$(dirname "$0")"
test -f build/Dockerfile
expected='sha256:979e616872f487315bfcbf0363702aec93e81d3caa74ffd134082fa0e0631c68'
actual="$(docker image inspect --format '{{.Id}}' python:3.12.16-slim-bookworm)"
if [ "$actual" != "$expected" ]; then
    echo 'Unexpected base image. Load the verified SOC 0.1.6 offline Python image.' >&2
    exit 1
fi
if docker image inspect soc/advisor:0.1.0 >/dev/null 2>&1; then
    echo 'Image tag already present. Check the existing test installation first.' >&2
    exit 1
fi
docker compose -f compose.yaml config -q
docker build --network none --pull=false --tag soc/advisor:0.1.0 ./build
docker image inspect --format '{{.Id}}' soc/advisor:0.1.0
