FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends zsh util-linux && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY src/ /app/src/
COPY tests/ /app/tests/

ENV PYTHONPATH=/app/src
ENTRYPOINT ["python3", "-m", "hunter_logger.cli"]
