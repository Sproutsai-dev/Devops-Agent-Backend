FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml /app/pyproject.toml
COPY app /app/app
COPY config /app/config
COPY scripts /app/scripts
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 app \
    && chown -R app /app
USER app
EXPOSE 8847
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8847"]
