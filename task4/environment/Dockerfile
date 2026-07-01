FROM python:3.11-slim

RUN pip install --no-cache-dir \
    reportlab==4.2.5 \
    pypdf==5.7.0

WORKDIR /app

COPY data /app/data

RUN python /app/data/build_inputs.py && \
    rm /app/data/support_tickets_source.txt && \
    rm /app/data/build_inputs.py
