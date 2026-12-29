@Library('shared-library') _

properties([
    parameters([
        choice(
            name: 'ACTION',
            choices: ['Build & Deploy', 'Deploy Last Build'],
            description: 'Build a new image or redeploy the latest pushed image'
        )
    ])
])

pipeline {

    agent any

    environment {
        // Git configuration. These repos publish from main.
        REPO_URL         = 'https://github.com/Sproutsai-dev/Devops-Agent-Backend.git'
        BRANCH           = 'main'
        CREDENTIALS_ID   = 'GitPullCredential'

        // Azure ACR. Image names follow the local compose images, sprouts-ops-api.
        IMAGE_NAME       = 'devops-agent-backend'
        COMPOSE_IMAGE    = 'sprouts-ops-api'
        DOCKERFILE       = 'Dockerfile'
        ACR_LOGIN_SERVER = 'sproutsai1.azurecr.io'

        // Container on the staging server. Env comes only from this pipeline.
        CONTAINER_NAME   = 'devops-api'
        COMPOSE_SERVICE  = 'devops-api'
        COMPOSE_CONTAINER = 'sprouts-ops-devops-api-1'
        DEPLOY_DIR       = '/opt/devops-agent'
        DOCKER_NETWORK   = 'devops-agent'
        HEALTH_URL       = 'http://127.0.0.1:8847/ready'
        CONTAINER_PORT   = '8847'
        // The API and its engine (chats, releases, connectors) run in this one container.
        API_MEMORY       = '4g'

        // Same staging host and key path as the existing sprouts backend pipeline.
        SSH_KEY          = '/home/azureuser/test-app-server.pem'
        SSH_HOST         = '20.244.12.136'
        SSH_USER         = 'azureuser'

        IMAGE_TAG        = 'latest'
        DEPLOY_ENV       = 'staging'

        // Every setting, address and secret of the DevOps agent is in this pipeline. The frontend has only the address of this API.
        OPS_ENV_FILE     = ''
        AUTH_MODE        = 'dev'
        MOCK_CONNECTORS  = 'false'
        SHADOW_MODE      = 'false'
        LLM_MODE         = 'hosted'
        OPS_ENV          = 'staging'
        APP_PUBLIC_URL   = 'https://devops.sproutsai.com'
        CONSOLE_URL      = 'https://devops.sproutsai.com'
        API_PUBLIC_URL   = 'https://devops-api.sproutsai.com'
        // This API's own address inside its container.
        OPS_AGENT_API_URL = 'http://127.0.0.1:8847'
        MONGO_URI        = ''
        MONGO_DB         = 'ops_agent'
        REDIS_URL        = 'redis://host.docker.internal:6379/0'
        REQUIRE_MONGO    = 'on'
        AZURE_TENANT_ID  = '9754dbc1-0544-466a-b2a9-1c2b49a55a67'
        AZURE_KEY_VAULT_URL = 'https://sprouts-test-1.vault.azure.net/'
        AZURE_SUBSCRIPTION_ID = '72bc6024-831a-4099-be81-b2078f00dd12'
        AZURE_ACR_NAME   = 'sproutsai1'
        AZURE_KEYFILE_PATH = '/home/azureuser/sprouts-staging-keyfile-21-03-2025.json'
        LLM_HOSTED_BASE_URL = 'https://qwen2.aiflow.net.in/v1'
        LLM_HOSTED_MODEL = '/models/model'
        LLM_HOSTED_CHAT_URL = 'https://qwen2.aiflow.net.in/v1/chat/completions'
        LLM_BEDROCK_MODEL = 'global.anthropic.claude-opus-4-6-v1'
        LLM_BEDROCK_REGION = 'ap-southeast-2'
        LLM_ALLOW_FALLBACK = ''
        JENKINS_URL      = 'https://jenkins.aiflow.net.in'
        // The one Jenkins account of the agent. JENKINS_ADMIN_TOKEN is bound from Jenkins credentials at deploy.
        JENKINS_USER     = 'niraj'
        PROMETHEUS_URL   = 'https://prometheus.aiflow.net.in'
        PROMETHEUS_USER  = ''
        PROMETHEUS_PASSWORD = ''
        GRAFANA_METRICS_URL = 'https://grafana-metrics.aiflow.net.in'
        GRAFANA_METRICS_USER = 'sandeep'
        GRAFANA_LOGS_URL = 'http://98.70.43.175:3200'
        GRAFANA_LOGS_USER = 'admin'
        CREDS_DIR        = '/home/azureuser/creds'
        VM_PEM_DIR       = '/home/azureuser/creds'
        VM_SSH_USER      = 'azureuser'
        VM_TEST_USER     = 'azureuser'
        VM_TEST_PORT     = '22'
        VM_HOST_SPROUTS_TEST_APP = 'host.docker.internal'
        SMTP_PORT        = '587'
        DECIDE_ADMIN_WRITES_NEED_APPROVAL = 'off'
        DECIDE_WARM      = 'on'
        DECIDE_MODEL_TIMEOUT = '8'
        AGENT_CHAT_LEARNING = 'on'
        LEARNING_HALF_LIFE_DAYS = '30'
        AGENT_TEAM       = 'on'
        AGENT_PLAN_REVIEW = 'on'
        AGENT_ORCHESTRATOR_MODEL = 'global.anthropic.claude-opus-4-6-v1'
        AGENT_RESEARCH_MODEL = 'global.anthropic.claude-opus-4-6-v1'
        AGENT_BUILD_MODEL = 'global.anthropic.claude-opus-4-6-v1'
        AGENT_REVIEW_MODEL = 'global.anthropic.claude-opus-4-6-v1'
        AGENT_TEAM_TIMEOUT = '120'
        AGENT_PLAN_REVIEW_TIMEOUT = '60'
        // off: alerts are sent as notices and mail, and an investigation runs only when a person asks for one.
        AGENT_AUTO_INVESTIGATE = 'off'
        AGENT_POLL       = 'on'
        AGENT_POLL_SECONDS = '300'
        AGENT_TRIGGER_COOLDOWN_MINUTES = '30'
        AGENT_TRIGGER_MIN_SEVERITY = 'warning'
        AGENT_WATCH_MINUTES = '10'
        AGENT_WATCH_INTERVAL_SECONDS = '60'
        AGENT_WATCH_FACTOR = '2.0'
        AGENT_WATCH_MIN_DELTA = '20'
        AGENT_WATCH_CONSECUTIVE = '2'
        AGENT_WATCH_MAX_ERRORS = '50'
        RELEASE_AUTO_ROLLBACK = 'on'
        TEAM_ALERT_EMAIL = 'dev@sproutsai.dev'
        RELEASE_MONITOR_SECONDS = '120'
        FIX_AGENT_URL    = ''
        FIX_AGENT_TOKEN  = ''
        // The deploy API for the SDLC agent. approval: its production deploys wait for an admin. direct: they start at once.
        SDLC_PROD_DEPLOYS = 'approval'
        DECIDE_MODE      = 'on'
        FOLLOWUP_MODE    = 'auto'
        // Secret values stay in Jenkins credentials. This file only names the IDs bound at deploy.
        // OPS_JWT_SECRET signs the sign-in JWT; a new value signs everyone out.
    }

    stages {

        // ==================================================
        // 1. CHECKOUT CODE
        // ==================================================

        stage('Checkout Code') {

            when {
                expression {
                    params.ACTION == 'Build & Deploy'
                }
            }

            steps {
                script {

                    echo "Repository: ${env.REPO_URL}"
                    echo "Branch: ${env.BRANCH}"

                    pullGitRepo(
                        env.REPO_URL,
                        env.BRANCH,
                        env.CREDENTIALS_ID
                    )

                    env.GIT_SHA = sh(
                        script: 'git rev-parse --short HEAD',
                        returnStdout: true
                    ).trim()

                    echo "Checked out commit: ${env.GIT_SHA}"
                }
            }
        }

        // ==================================================
        // 2. UNIT TESTS
        // A failing pytest run stops the pipeline before the image is built.
        // ==================================================

        stage('Run Unit Test Cases') {

            when {
                expression {
                    params.ACTION == 'Build & Deploy'
                }
            }

            steps {

                sh '''#!/bin/bash
set -euo pipefail

echo "Running backend unit tests for DEPLOY_ENV=$DEPLOY_ENV"

# Left behind by builds that made a virtual environment on this machine.
rm -rf .ci-venv

# The tests run in the same Python image as the backend, so this machine needs only Docker.
# The container gets the checked out commit and nothing else: no address and no secret of this pipeline is in its environment.
# The folder name matters: the knowledge test looks for the code under Devops-Agent-Backend.
git archive --format=tar HEAD | docker run --rm -i python:3.12-slim sh -ec '
mkdir -p /srv/Devops-Agent-Backend
cd /srv/Devops-Agent-Backend
tar -xf -
pip install --quiet --no-cache-dir --root-user-action=ignore --disable-pip-version-check ".[dev]"
pytest -q
'
'''
            }
        }

        // ==================================================
        // 3. DOCKER LOGIN TO ACR
        // ==================================================
        // NOTE: In every sh block below, the shebang (#!/bin/bash) MUST be
        // the very first characters right after the opening ''' - Jenkins only
        // honours a shebang on the first line. Otherwise the script runs under
        // /bin/sh (dash), which has no "pipefail" and fails with:
        //   "set: Illegal option -o pipefail"

        stage('Docker Login to Azure ACR') {

            when {
                expression {
                    params.ACTION == 'Build & Deploy'
                }
            }

            steps {

                withCredentials([
                    string(
                        credentialsId: 'AZURE_CLIENT_ID',
                        variable: 'AZURE_CLIENT_ID'
                    ),
                    string(
                        credentialsId: 'AZURE_CLIENT_SECRET',
                        variable: 'AZURE_CLIENT_SECRET'
                    )
                ]) {

                    sh '''#!/bin/bash
set -euo pipefail
set +x

echo "$AZURE_CLIENT_SECRET" | docker login \
    "$ACR_LOGIN_SERVER" \
    --username "$AZURE_CLIENT_ID" \
    --password-stdin

echo "ACR login successful."
'''
                }
            }
        }

        // ==================================================
        // 4. BUILD AND PUSH IMAGE
        // ==================================================

        stage('Build & Push Image') {

            when {
                expression {
                    params.ACTION == 'Build & Deploy'
                }
            }

            steps {

                sh '''#!/bin/bash
set -euo pipefail

IMAGE="${ACR_LOGIN_SERVER}/${IMAGE_NAME}"

echo "Building Devops Agent backend image..."

docker build \
    --file "${DOCKERFILE}" \
    --tag "${IMAGE}:${GIT_SHA}" \
    --tag "${IMAGE}:${IMAGE_TAG}" \
    .

echo "Pushing commit-specific image..."

docker push "${IMAGE}:${GIT_SHA}"

echo "Pushing latest image..."

docker push "${IMAGE}:${IMAGE_TAG}"

echo "Image build and push completed."
'''
            }
        }

        // ==================================================
        // 5. PULL IMAGE ON DEPLOYMENT SERVER
        // ==================================================

        stage('Pull Image on Server') {

            steps {

                withCredentials([
                    string(
                        credentialsId: 'AZURE_CLIENT_ID',
                        variable: 'AZURE_CLIENT_ID'
                    ),
                    string(
                        credentialsId: 'AZURE_CLIENT_SECRET',
                        variable: 'AZURE_CLIENT_SECRET'
                    )
                ]) {

                    sh '''#!/bin/bash
set -euo pipefail
set +x

echo "Authenticating deployment server with ACR..."

printf '%s' "$AZURE_CLIENT_SECRET" | ssh \
    -i "$SSH_KEY" \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    "$SSH_USER@$SSH_HOST" \
    "docker login '$ACR_LOGIN_SERVER' \
        --username '$AZURE_CLIENT_ID' \
        --password-stdin"

echo "Pulling backend image on deployment server..."

ssh \
    -i "$SSH_KEY" \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    "$SSH_USER@$SSH_HOST" \
    "docker pull '$ACR_LOGIN_SERVER/$IMAGE_NAME:$IMAGE_TAG'"

echo "Image pulled successfully."
'''
                }
            }
        }

        // ==================================================
        // 6. RUN BACKEND CONTAINER
        // Every runtime variable is defined in this Jenkinsfile.
        // Secret values are bound from Jenkins credentials, not written in this file.
        // AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are not here: the backend reads them from Azure Key Vault.
        // The server .env files are not read.
        // ==================================================

        stage('Run Backend Container') {

            steps {

                withCredentials([
                    string(credentialsId: 'AZURE_CLIENT_ID', variable: 'AZURE_CLIENT_ID'),
                    string(credentialsId: 'AZURE_CLIENT_SECRET', variable: 'AZURE_CLIENT_SECRET'),
                    string(credentialsId: 'AWS_BEARER_TOKEN_BEDROCK', variable: 'AWS_BEARER_TOKEN_BEDROCK'),
                    string(credentialsId: 'GITHUB_TOKEN', variable: 'GITHUB_TOKEN'),
                    string(credentialsId: 'JENKINS_ADMIN_TOKEN', variable: 'JENKINS_ADMIN_TOKEN'),
                    string(credentialsId: 'GRAFANA_METRICS_PASSWORD', variable: 'GRAFANA_METRICS_PASSWORD'),
                    string(credentialsId: 'GRAFANA_LOGS_PASSWORD', variable: 'GRAFANA_LOGS_PASSWORD'),
                    string(credentialsId: 'WINDOWS_SSH_PASSWORD', variable: 'WINDOWS_SSH_PASSWORD'),
                    string(credentialsId: 'OPS_INTERNAL_TOKEN', variable: 'OPS_INTERNAL_TOKEN'),
                    string(credentialsId: 'OPS_WEBHOOK_TOKEN', variable: 'OPS_WEBHOOK_TOKEN'),
                    string(credentialsId: 'OPS_JWT_SECRET', variable: 'OPS_JWT_SECRET'),
                    string(credentialsId: 'SDLC_AGENT_TOKEN', variable: 'SDLC_AGENT_TOKEN')
                ]) {

                    sh '''#!/bin/bash
set -euo pipefail
set +x

# Logic block: pack every backend variable from this pipeline into one payload.
ENV_B64=$(python3 - <<'PY'
import base64
import os

keys = [
    "OPS_ENV_FILE", "AUTH_MODE", "MOCK_CONNECTORS", "SHADOW_MODE", "LLM_MODE", "OPS_ENV",
    "APP_PUBLIC_URL", "CONSOLE_URL", "API_PUBLIC_URL", "OPS_AGENT_API_URL", "MONGO_URI", "MONGO_DB", "REDIS_URL",
    "REQUIRE_MONGO", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID",
    "AZURE_KEY_VAULT_URL", "AZURE_SUBSCRIPTION_ID", "AZURE_ACR_NAME", "AZURE_KEYFILE_PATH",
    "GITHUB_TOKEN", "AWS_BEARER_TOKEN_BEDROCK",
    "LLM_HOSTED_BASE_URL", "LLM_HOSTED_MODEL", "LLM_HOSTED_CHAT_URL", "LLM_BEDROCK_MODEL",
    "LLM_BEDROCK_REGION", "LLM_ALLOW_FALLBACK", "JENKINS_URL", "JENKINS_USER", "JENKINS_ADMIN_TOKEN",
    "PROMETHEUS_URL", "PROMETHEUS_USER", "PROMETHEUS_PASSWORD", "GRAFANA_METRICS_URL",
    "GRAFANA_METRICS_USER", "GRAFANA_METRICS_PASSWORD", "GRAFANA_LOGS_URL", "GRAFANA_LOGS_USER",
    "GRAFANA_LOGS_PASSWORD", "CREDS_DIR", "VM_PEM_DIR", "VM_SSH_USER", "VM_TEST_USER", "VM_TEST_PORT",
    "VM_HOST_SPROUTS_TEST_APP", "WINDOWS_SSH_PASSWORD", "SMTP_PORT", "OPS_INTERNAL_TOKEN",
    "OPS_WEBHOOK_TOKEN", "DECIDE_ADMIN_WRITES_NEED_APPROVAL", "DECIDE_WARM", "DECIDE_MODEL_TIMEOUT",
    "AGENT_CHAT_LEARNING", "LEARNING_HALF_LIFE_DAYS", "AGENT_TEAM", "AGENT_PLAN_REVIEW",
    "AGENT_ORCHESTRATOR_MODEL", "AGENT_RESEARCH_MODEL", "AGENT_BUILD_MODEL", "AGENT_REVIEW_MODEL",
    "AGENT_TEAM_TIMEOUT", "AGENT_PLAN_REVIEW_TIMEOUT", "AGENT_AUTO_INVESTIGATE", "AGENT_POLL",
    "AGENT_POLL_SECONDS", "AGENT_TRIGGER_COOLDOWN_MINUTES", "AGENT_TRIGGER_MIN_SEVERITY",
    "AGENT_WATCH_MINUTES", "AGENT_WATCH_INTERVAL_SECONDS", "AGENT_WATCH_FACTOR",
    "AGENT_WATCH_MIN_DELTA", "AGENT_WATCH_CONSECUTIVE", "AGENT_WATCH_MAX_ERRORS",
    "RELEASE_AUTO_ROLLBACK", "OPS_JWT_SECRET", "SDLC_AGENT_TOKEN", "SDLC_PROD_DEPLOYS",
    "TEAM_ALERT_EMAIL", "RELEASE_MONITOR_SECONDS", "FIX_AGENT_URL", "FIX_AGENT_TOKEN", "DECIDE_MODE", "FOLLOWUP_MODE",
]
lines = [f"{key}={os.environ.get(key, '')}" for key in keys]
# chr(10) is a line break. A backslash here would be changed by Jenkins before Python sees it.
print(base64.b64encode(chr(10).join(lines).encode()).decode())
PY
)

ssh \
    -i "$SSH_KEY" \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    "$SSH_USER@$SSH_HOST" \
    "ACR_LOGIN_SERVER='$ACR_LOGIN_SERVER' \
     IMAGE_NAME='$IMAGE_NAME' \
     IMAGE_TAG='$IMAGE_TAG' \
     COMPOSE_IMAGE='$COMPOSE_IMAGE' \
     CONTAINER_NAME='$CONTAINER_NAME' \
     COMPOSE_SERVICE='$COMPOSE_SERVICE' \
     COMPOSE_CONTAINER='$COMPOSE_CONTAINER' \
     DEPLOY_DIR='$DEPLOY_DIR' \
     DOCKER_NETWORK='$DOCKER_NETWORK' \
     HEALTH_URL='$HEALTH_URL' \
     CONTAINER_PORT='$CONTAINER_PORT' \
     API_MEMORY='$API_MEMORY' \
     CREDS_DIR='$CREDS_DIR' \
     AZURE_KEYFILE_PATH='$AZURE_KEYFILE_PATH' \
     ENV_B64='$ENV_B64' \
     bash -s" <<'REMOTE_SCRIPT'

set -euo pipefail

IMAGE="$ACR_LOGIN_SERVER/$IMAGE_NAME:$IMAGE_TAG"
ENV_FILE="/tmp/${CONTAINER_NAME}.env"

echo "======================================"
echo "Starting Devops Agent backend deployment"
echo "======================================"

# Logic block: the agent reads the same creds folder and keyfile the other staging pipelines use.
if [ ! -d "$CREDS_DIR" ]; then
    echo "ERROR: $CREDS_DIR is missing."
    exit 1
fi

if [ ! -f "$AZURE_KEYFILE_PATH" ]; then
    echo "ERROR: Azure keyfile is missing: $AZURE_KEYFILE_PATH"
    exit 1
fi

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "ERROR: Backend image is not available."
    exit 1
fi

echo "Using image: $IMAGE"

docker tag "$IMAGE" "$COMPOSE_IMAGE:latest"
docker tag "$IMAGE" "$COMPOSE_IMAGE:$IMAGE_TAG"

# Logic block: stop the old compose container so the new one can bind the same port.
if [ -f "$DEPLOY_DIR/docker-compose.yml" ]; then
    (cd "$DEPLOY_DIR" && docker compose stop "$COMPOSE_SERVICE") >/dev/null 2>&1 || true
fi
docker rm -f "$CONTAINER_NAME" "$COMPOSE_CONTAINER" >/dev/null 2>&1 || true

docker network create "$DOCKER_NETWORK" >/dev/null 2>&1 || true
for ui in devops-ui sprouts-ops-devops-ui-1; do
    if docker inspect "$ui" >/dev/null 2>&1; then
        docker network connect "$DOCKER_NETWORK" "$ui" >/dev/null 2>&1 || true
    fi
done

# Logic block: use the server's own config and sub-agent folders only when they have files. An empty folder would hide the config in the image.
MOUNTS=()
for folder in Devops-Agent-Backend/config Devops-Sub-Agent; do
    if [ -n "$(ls -A "$DEPLOY_DIR/$folder" 2>/dev/null)" ]; then
        MOUNTS+=(-v "$DEPLOY_DIR/$folder:/srv/$folder:ro")
    else
        echo "Not mounted, no files in it: $DEPLOY_DIR/$folder"
    fi
done

umask 077
printf '%s' "$ENV_B64" | base64 -d > "$ENV_FILE"

echo "Starting backend container from Jenkins variables..."

docker run -d \
    --init \
    --name "$CONTAINER_NAME" \
    --network "$DOCKER_NETWORK" \
    --network-alias devops-api \
    --restart unless-stopped \
    --memory "$API_MEMORY" \
    --env-file "$ENV_FILE" \
    --add-host=host.docker.internal:host-gateway \
    -p "127.0.0.1:${CONTAINER_PORT}:${CONTAINER_PORT}" \
    ${MOUNTS[@]+"${MOUNTS[@]}"} \
    -v "$CREDS_DIR:$CREDS_DIR:ro" \
    -v "$AZURE_KEYFILE_PATH:$AZURE_KEYFILE_PATH:ro" \
    -v /var/run/tailscale:/var/run/tailscale:ro \
    "$IMAGE"

rm -f "$ENV_FILE" "${ENV_FILE}.next"

echo "Verifying backend health at $HEALTH_URL ..."

ok=0
# Up to two minutes: at the start the backend reads Key Vault and connects to the database.
for attempt in $(seq 1 24); do
    if curl -fsS "$HEALTH_URL" >/dev/null; then
        ok=1
        break
    fi
    sleep 5
done

if [ "$ok" != "1" ]; then
    echo "ERROR: Backend failed to become healthy."
    docker logs --tail 100 "$CONTAINER_NAME" || true
    exit 1
fi

echo "======================================"
echo "Backend deployment completed"
echo "======================================"

docker ps --filter "name=$CONTAINER_NAME"

REMOTE_SCRIPT

echo "Backend deployment command completed."
'''
                }
            }
        }
    }

    post {

        always {
            echo "Jenkins build #${BUILD_NUMBER} completed with status: ${currentBuild.currentResult}"
        }

        success {
            echo "Devops Agent backend staging deployment SUCCESSFUL"
        }

        failure {
            echo "Devops Agent backend staging deployment FAILED"
        }
    }
}
