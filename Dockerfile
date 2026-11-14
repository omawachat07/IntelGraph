# IntelGraph Threat Intelligence & Infrastructure Explorer
# Multi-Stage Production Dockerfile

FROM python:3.12-slim AS builder

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

# Final runtime image
FROM python:3.12-slim AS runtime

LABEL maintainer="IntelGraph Security Engineering <omawachat07@gmail.com>"
LABEL description="IntelGraph — Public Threat Intelligence & Infrastructure Explorer"

# Set secure runtime defaults
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    INTELGRAPH_ENV=production \
    PORT=8502

WORKDIR /app

# Install runtime dependencies (curl for container health checks)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged service user
RUN groupadd -r intelgraph && useradd -r -g intelgraph -d /app -s /sbin/nologin intelgraph

# Copy installed Python packages from builder
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application source code
COPY --chown=intelgraph:intelgraph app/ /app/app/
COPY --chown=intelgraph:intelgraph intelgraph/ /app/intelgraph/
COPY --chown=intelgraph:intelgraph assets/ /app/assets/
COPY --chown=intelgraph:intelgraph pyproject.toml run.py /app/

# Create runtime directories with appropriate permissions
RUN mkdir -p /app/data/backups /app/data/exports /app/data/sessions && \
    chown -R intelgraph:intelgraph /app/data

USER intelgraph

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python run.py health || exit 1

EXPOSE 8502 8000

# Default entrypoint starts the dashboard
ENTRYPOINT ["python", "run.py"]
CMD ["dashboard", "--host", "0.0.0.0", "--port", "8502"]
