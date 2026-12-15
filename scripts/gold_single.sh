#!/bin/bash
# usage: gold_single.sh <acr-repo> <digest>
# Promotes one digest to GOLD only. Never adds a release tag (D9, D13).
set -euo pipefail
REPO=$1
DIGEST=$2
ACR=sproutsai1.azurecr.io
# Repo must be in the service registry; digest must be sha256: + 64 hex.
az acr login --name sproutsai1
docker pull "$ACR/$REPO@$DIGEST"
docker tag  "$ACR/$REPO@$DIGEST" "$ACR/$REPO:GOLD"
docker push "$ACR/$REPO:GOLD"
