#!/bin/bash
# Template that already accepts the release number (D14).
# The agent checks ${1} before every full production release.
# Live usage writes the versioned release tag and GOLD images in ACR.
# Production Jenkins jobs keep TAG=GOLD; they do not deploy ${RELEASE_TAG}.
set -euo pipefail
RELEASE_TAG=${1:?usage: azure-release.sh release-X.YY.ZZ}
echo "Would tag images ${RELEASE_TAG} and GOLD (shadow-safe template)"
