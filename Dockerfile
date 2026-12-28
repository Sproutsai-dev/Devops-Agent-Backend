# The tailscale program only asks the server's own Tailscale (its socket is mounted by docker-compose.yml) for addresses.
FROM tailscale/tailscale:stable AS tailscale

FROM python:3.12-slim
# Same folder layout as the workspace, so the paths between the apps are the same as outside Docker.
WORKDIR /srv/Devops-Agent-Backend
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=tailscale /usr/local/bin/tailscale /usr/local/bin/tailscale
# uid 1000 is the first user of an Ubuntu server (azureuser), who owns the mounted key files.
RUN useradd --create-home --uid 1000 app
COPY --chown=app:app pyproject.toml README.md ./
COPY --chown=app:app app ./app
COPY --chown=app:app config ./config
COPY --chown=app:app scripts ./scripts
RUN pip install --no-cache-dir .
USER app
EXPOSE 8847
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8847"]
