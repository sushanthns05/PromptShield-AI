# The gateway. Build it from the repository root; .dockerignore lists what may enter the image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt

# Owned by root, so the running gateway cannot change its own code, rules or training data
COPY LICENSE .
COPY backend backend
COPY research research
# Train once here instead of at every start
RUN python -m backend.app.ml.saved_model

RUN useradd --system --uid 10001 --no-create-home gateway
USER 10001

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --start-interval=2s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"]
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
