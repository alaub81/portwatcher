# syntax=docker/dockerfile:1
FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

# Install only required system packages.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir -r /app/requirements.txt

# Create the application user and directories.
WORKDIR /app
RUN adduser --disabled-password --gecos "" --home /app --uid 10001 app \
 && mkdir -p /usr/share/GeoIP \
 && chown -R app:app /app /usr/share/GeoIP

# Copy runtime files.
COPY --chown=app:app portwatcher.py /app/portwatcher.py
COPY --chown=app:app entrypoint.sh /app/entrypoint.sh
COPY --chown=app:app healthcheck.sh /app/healthcheck.sh
RUN chmod +x /app/*.sh

EXPOSE 5555/tcp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/bin/sh", "/app/healthcheck.sh"]

USER 10001:10001
ENTRYPOINT ["/app/entrypoint.sh"]
