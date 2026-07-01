FROM python:3.11-slim

RUN apt-get update && apt-get install -y \
    gcc \
    make \
    git \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir pytest==8.4.1

WORKDIR /app

COPY app /app

RUN git init && \
    git config user.name "Harbor Task" && \
    git config user.email "harbor@example.invalid" && \
    git add . && \
    git commit -m "vulnerable tlv parser" && \
    make
