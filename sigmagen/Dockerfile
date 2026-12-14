FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/app/hf-cache \
    SIGMAGEN_DATA_DIR=/app/data \
    LOCAL_MODEL_DIR=/models/Qwen3-1.7B-SigmaRL \
    LLM_PROVIDER=local \
    LOCAL_DEVICE=cpu

WORKDIR /app

# git: `sigmagen ingest sigma` clones SigmaHQ (it falls back to a zip without it).
# build-essential: chromadb 0.5.3 pins chroma-hnswlib==0.7.3, which has no
# Python 3.12 wheel and is compiled from source (needs a C++ compiler).
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git build-essential \
    && rm -rf /var/lib/apt/lists/*

# torch first, so sentence-transformers doesn't pull its own build. CPU-only by
# default (k8s); docker-compose.yml passes a CUDA index for GPU dev builds.
ARG TORCH_INDEX_URL=https://download.pytorch.org/whl/cpu
RUN pip install torch==2.13.0 --index-url ${TORCH_INDEX_URL}

COPY requirements.txt .
# chroma-hnswlib compiles with -march=native by default, i.e. for the build machine's
# CPU (the CI runner). On a k8s node without those instructions (AVX2/AVX-512) the
# container then dies at startup with SIGILL (exit code 132). Build portable code.
RUN HNSWLIB_NO_NATIVE=1 pip install -r requirements.txt

# Bake the embedding model into the image so retrieval works offline.
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"

# Code + the committed knowledge base (data/chroma). The LLM weights are NOT in the
# image — they are mounted at /models (fetched by scripts/get_model.py from Hugging
# Face or the GitLab package registry, depending on MODEL_SOURCE).
COPY pyproject.toml README.md ./
COPY sigmagen ./sigmagen
COPY scripts ./scripts
COPY data/chroma ./data/chroma
RUN pip install --no-deps -e .

# Everything needed at runtime is now local; never reach out to Hugging Face.
ENV HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1

EXPOSE 8000

CMD ["sigmagen", "serve", "--host", "0.0.0.0", "--port", "8000"]
