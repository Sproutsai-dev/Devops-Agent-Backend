# The engine (engine/): checked and bundled into one file.
FROM node:22-bookworm-slim AS engine
WORKDIR /build
COPY engine/package.json engine/package-lock.json ./
RUN npm ci
COPY engine ./
RUN npm run check && npm run build

# The tailscale program only asks the server's own Tailscale (its socket is mounted at start) for addresses.
FROM tailscale/tailscale:stable AS tailscale

FROM python:3.12-slim
# Same folder layout as the workspace, so the paths between the apps are the same as outside Docker.
WORKDIR /srv/Devops-Agent-Backend
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 NODE_ENV=production AZURE_CORE_COLLECT_TELEMETRY=no
# ssh opens the DGX and Windows machines; az runs the Azure steps.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && python -m venv /opt/az \
    && /opt/az/bin/pip install --no-cache-dir azure-cli==2.94.1 \
    && ln -s /opt/az/bin/az /usr/local/bin/az
COPY --from=engine /usr/local/bin/node /usr/local/bin/node
COPY --from=tailscale /usr/local/bin/tailscale /usr/local/bin/tailscale
# uid 1000 is the first user of an Ubuntu server (azureuser), who owns the mounted key files.
RUN useradd --create-home --uid 1000 app
COPY --chown=app:app pyproject.toml README.md docker-entrypoint.sh ./
COPY --chown=app:app app ./app
COPY --chown=app:app config ./config
# A folder mounted over config can lack these files. The apps then read this copy.
COPY --chown=app:app config ./config-default
COPY --chown=app:app scripts ./scripts
# The source stays readable, so questions about how releases work are answered from the code.
COPY --chown=app:app engine ./engine
COPY --chown=app:app --from=engine /build/dist ./engine/dist
RUN pip install --no-cache-dir .
USER app
EXPOSE 8847
ENTRYPOINT ["sh", "./docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8847"]
