FROM python:3.13-alpine AS builder
RUN apk upgrade --no-cache && pip install --no-cache-dir --target=/deps 'msgpack>=1.2.3' 'setuptools>=78.1.1' 'urllib3>=2.8.0'
FROM python:3.13-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/deps
WORKDIR /app
RUN apk upgrade --no-cache && find /usr/local -iname '*msgpack*' -o -iname '*setuptools*' -o -iname '*urllib3*' | xargs rm -rf; rm -rf /usr/local/lib/python3.13/ensurepip /usr/local/bin/pip* && addgroup -S appgroup && adduser -S -G appgroup -u 10001 appuser
COPY --from=builder /deps /deps
COPY app/__init__.py app/secure.py app/main.py ./app/
RUN chown -R appuser:appgroup /app /deps
USER appuser
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import app.secure" || exit 1
CMD ["python", "-m", "app.main"]
