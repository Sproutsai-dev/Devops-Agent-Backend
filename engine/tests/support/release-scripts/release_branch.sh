#!/bin/bash

# Define the repositories and branch details
REPOS=(
    "git@github.com:Sproutsai-dev/sproutsai-backend.git"
    "git@github.com:sproutsai-engg/scheduler-backend.git"
    "git@github.com:Sproutsai-dev/sproutsai-frontend.git"
    "git@github.com:sproutsai-engg/topic_similarity.git"
    "git@github.com:sproutsai-engg/interview-agent.git"
    "git@github.com:sproutsai-engg/Job_parser-Job_generation-Email_generation-Resume_Parser.git"
    "git@github.com:sproutsai-engg/browsing-agent.git"
    "git@github.com:sproutsai-engg/queue_manager_nlp.git"
    "git@github.com:sproutsai-engg/resume-matching.git"
    "git@github.com:sproutsai-engg/job_description_generation.git"
    "git@github.com:sproutsai-engg/filters.git"
    "git@github.com:sproutsai-engg/auto_sourcing_pipeline.git"
    "git@github.com:sproutsai-engg/question_generation.git"
    "git@github.com:sproutsai-engg/email.git"
    "git@github.com:sproutsai-engg/score.git"
    "git@github.com:sproutsai-dev/ai-slackbot.git"
    "git@github.com:Sproutsai-dev/agentic-analytics.git"
    "git@github.com:Sproutsai-dev/sprouts_autoscheduling_nlp_backend"
    "git@github.com:sproutsai-engg/llm_gateway.git"
    "git@github.com:sproutsai-engg/sourcing_agent_frontend.git"
    "git@github.com/sproutsai-engg/multi_source_candidate_enrichment.git"
    "git@github.com:sproutsai-engg/assessment-service"    
# Add all other repositories here
)
RELEASE_BRANCH="release/0.01.28"
BASE_BRANCH="dev"

# Directory to clone the repositories (temporary workspace)
WORKSPACE_DIR="/tmp/release_branch_creation"

# Create the workspace directory
mkdir -p "$WORKSPACE_DIR"
cd "$WORKSPACE_DIR" || exit 1

# Loop through each repository
for REPO in "${REPOS[@]}"; do
    echo "Processing repository: $REPO"

    # Extract the repository name
    REPO_NAME=$(basename -s .git "$REPO")

    # Clone the repository
    git clone "$REPO" "$REPO_NAME"

    if [ $? -ne 0 ]; then
        echo "Failed to clone $REPO. Skipping."
        continue
    fi

    cd "$REPO_NAME" || continue

    # Checkout the base branch
    git checkout "$BASE_BRANCH"

    if [ $? -ne 0 ]; then
        echo "Failed to checkout $BASE_BRANCH in $REPO. Skipping."
        cd ..
        rm -rf "$REPO_NAME"
        continue
    fi

    # Pull the latest changes
    git pull origin "$BASE_BRANCH"

    # Create the release branch
    git checkout -b "$RELEASE_BRANCH"

    if [ $? -ne 0 ]; then
        echo "Failed to create branch $RELEASE_BRANCH in $REPO. Skipping."
        cd ..
        rm -rf "$REPO_NAME"
        continue
    fi

    # Push the new branch to the remote
    git push origin "$RELEASE_BRANCH"

    if [ $? -ne 0 ]; then
        echo "Failed to push branch $RELEASE_BRANCH to $REPO."
    else
        echo "Successfully created and pushed $RELEASE_BRANCH for $REPO."
    fi

    # Clean up
    cd ..
    rm -rf "$REPO_NAME"
done

# Clean up workspace directory
cd ..
rm -rf "$WORKSPACE_DIR"

echo "Branch creation process completed."

