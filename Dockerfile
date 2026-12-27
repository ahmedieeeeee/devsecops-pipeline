# Image for the SECURE sample app only.
# app/vulnerable.py is a teaching demo and is deliberately not copied in.
FROM python:3.13-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create a dedicated non-root user; the app never runs as root.
RUN apk upgrade --no-cache && pip uninstall -y msgpack setuptools urllib3 2>/dev/null; pip install --no-cache-dir --upgrade 'msgpack>=1.2.3' 'setuptools>=78.1.1' 'urllib3>=2.8.0'; rm -rf /usr/local/lib/python3.13/site-packages/msgpack-1.1.2* /usr/local/lib/python3.13/site-packages/setuptools-70.3.0* /usr/local/lib/python3.13/site-packages/urllib3-2.7.0* /usr/local/lib/python3.13/ensurepip/_bundled/*setuptools* /usr/local/lib/python3.13/ensurepip/_bundled/*urllib3* 2>/dev/null; true && addgroup -S appgroup && adduser -S -G appgroup -u 10001 appuser

# Copy only the secure application code (stdlib-only, so no pip install).
COPY app/__init__.py app/secure.py app/main.py ./app/
RUN chown -R appuser:appgroup /app

USER appuser

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import app.secure" || exit 1

CMD ["python", "-m", "app.main"]
