# Image for the SECURE sample app only.
# app/vulnerable.py is a teaching demo and is deliberately not copied in.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create a dedicated non-root user; the app never runs as root.
RUN groupadd --system appgroup \
    && useradd --system --gid appgroup --uid 10001 appuser

# Copy only the secure application code (stdlib-only, so no pip install).
COPY app/__init__.py app/secure.py app/main.py ./app/
RUN chown -R appuser:appgroup /app

USER appuser

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import app.secure" || exit 1

CMD ["python", "-m", "app.main"]
