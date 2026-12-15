#!/bin/bash
# Template that already accepts the release branch (D14).
set -euo pipefail
RELEASE_BRANCH=${1:?usage: release_branch.sh release/X.YY.ZZ}
echo "Would create ${RELEASE_BRANCH} in every registry repo (shadow-safe template)"
