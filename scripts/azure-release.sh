#!/bin/bash
# Template that already accepts the release number (D14).
# The agent checks ${1} before every full production release.
set -euo pipefail
RELEASE_TAG=${1:?usage: azure-release.sh release-X.YY.ZZ}
echo "Would tag images ${RELEASE_TAG} (shadow-safe template)"
