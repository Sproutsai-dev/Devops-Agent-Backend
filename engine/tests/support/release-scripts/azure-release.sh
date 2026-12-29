#!/bin/bash

# Configuration
ACR_NAME="sproutsai1"
ACR_LOGIN_SERVER="sproutsai1.azurecr.io"

IMAGES=(
    "ai-slackbot"
    "assesment-service"
    "autosourcing"
    "browsing-agent"
    "email"
    "filter"
    "interviewagent"
    "job-desc-gen"
    "mergeparser"
    "question-gen"
    "answer-gen"
    "queue-manager-nlp-match"
    "queue-manager-nlp-parser"
    "resume_match"
    "topicsimilarity"
    "schedulerbackend"
    "sprouts-frontend"
    "sptsbackend"
    "autoscheduling"
    "agentic-analytics"
    "llm-gateway"
    "sourcing_agent_frontend"
    "multisourcecandidateenrichment"
    # Added images
    "sprouts-enrichment"
    "linkedin-profile-parser"
)

RELEASE_DIR="release_tags"
DATE=$(date +%Y-%m-%d)

# Remove argument check if using hard-coded tag
RELEASE_TAG="release-0.01.28"

echo "✅ Running ACR gold tag with RELEASE_TAG=${RELEASE_TAG}"

# Ensure the release directory exists
mkdir -p "$RELEASE_DIR"
RELEASE_FILE="$RELEASE_DIR/${DATE}_${RELEASE_TAG}.json"
echo "{}" > "$RELEASE_FILE"

# Login to ACR
echo "🔐 Logging into Azure Container Registry..."
az acr login --name "$ACR_NAME" || exit 1

process_image() {
    local repo=$1
    echo "📦 Processing $repo"

    # List tags for this repository
    all_tags=$(az acr repository show-tags \
        --name "$ACR_NAME" \
        --repository "$repo" \
        --output tsv)

    echo "🔖 All tags for $repo: $all_tags"

    # Pull the latest image
    docker pull "$ACR_LOGIN_SERVER/$repo:latest"

    # Tag locally as GOLD and release
    docker tag "$ACR_LOGIN_SERVER/$repo:latest" "$ACR_LOGIN_SERVER/$repo:GOLD"
    docker tag "$ACR_LOGIN_SERVER/$repo:latest" "$ACR_LOGIN_SERVER/$repo:${RELEASE_TAG}"

    # Push the new tags
    docker push "$ACR_LOGIN_SERVER/$repo:GOLD"
    docker push "$ACR_LOGIN_SERVER/$repo:${RELEASE_TAG}"

    echo "✅ Tagged $repo:latest → GOLD and ${RELEASE_TAG}"

    # Exclude latest, GOLD, and this release
    excluded_tags=$(echo "$all_tags" \
        | grep -vE "^(latest|GOLD|${RELEASE_TAG#release-})$")

    if [ -n "$excluded_tags" ]; then
        tags_json=$(echo "$excluded_tags" | jq -R -s -c 'split("\n")[:-1]')
    else
        tags_json="[]"
    fi

    jq --arg image "$repo" --argjson tags "$tags_json" \
       '.[$image] = $tags' "$RELEASE_FILE" > tmp.json && mv tmp.json "$RELEASE_FILE"
}

for image in "${IMAGES[@]}"; do
    process_image "$image"
done

echo "📄 Release JSON written to $RELEASE_FILE"
