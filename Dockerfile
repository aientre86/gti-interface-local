FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/gti-bulk-client:/app/mcp-security/server/gti \
    TMPDIR=/app/.cache \
    HOST=0.0.0.0 \
    PORT=8080

WORKDIR /app

# Create a non-root user for running the application
RUN groupadd --system appuser && useradd --system --gid appuser --create-home appuser

# Install Python dependencies for both the web app and the GTI MCP server
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy GTI MCP server and bulk client application
COPY mcp-security/server/gti ./mcp-security/server/gti
COPY gti-bulk-client ./gti-bulk-client

# Ensure no local .env files are baked into the image and prepare cache directory
RUN rm -f /app/gti-bulk-client/.env /app/.env /app/mcp-security/server/gti/.env \
    && mkdir -p /app/.cache \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8080\")}/api/auth/config', timeout=3)" || exit 1

CMD ["sh", "-c", "uvicorn app:app --app-dir gti-bulk-client --host 0.0.0.0 --port ${PORT}"]
