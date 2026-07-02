FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    git \
    libc6-dev \
    make \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir pytest==8.4.1

WORKDIR /app

COPY app /app

RUN python3 examples/make_examples.py \
    && git init \
    && git config user.email "task@example.invalid" \
    && git config user.name "Task Builder" \
    && git add . \
    && git commit -m "MiniConfig VM task base" \
    && make clean \
    && make
