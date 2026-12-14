FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies (tshark)
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y tshark libmagic1 && rm -rf /var/lib/apt/lists/*

ADD ./requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
# OpenCTI client without its connector-framework pins (fastapi, uvicorn, pika), which
# would change the backend's own versions; the libraries the client imports are pinned
# to pycti 6.8.11's versions instead (none of them is used by the backend itself).
RUN pip install --no-cache-dir --no-deps pycti==6.8.11 && \
    pip install --no-cache-dir "python-magic~=0.4.27" "python_json_logger~=3.3.0" "PyYAML~=6.0" \
        "cachetools~=5.5.2" "prometheus-client~=0.22.1" "opentelemetry-api~=1.35.0" \
        "opentelemetry-sdk~=1.35.0" "deprecation~=2.1.0" "datefinder~=0.7.3" "filigran-sseclient>=1.0.2"

ADD . .


CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]