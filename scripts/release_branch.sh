#!/bin/bash
# Template that already accepts the release branch (D14).
# Creates release/X.YY.ZZ. azure-release.sh then writes the versioned tag and GOLD.
# Prod Jenkins jobs still deploy GOLD, not the versioned release tag.
set -euo pipefail
RELEASE_BRANCH=${1:?usage: release_branch.sh release/X.YY.ZZ}
echo "Would create ${RELEASE_BRANCH} in every registry repo (shadow-safe template)"
