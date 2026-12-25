FROM --platform=$BUILDPLATFORM node:22-slim AS web
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
COPY src/opspilot/environment.js /build/src/opspilot/environment.js
RUN npm run build

FROM registry.k8s.io/kubectl:v1.36.1 AS kubectl

FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY --from=web /build/src/opspilot/dashboard ./src/opspilot/dashboard
RUN pip install --no-cache-dir ".[postgres]" && useradd --uid 10001 --create-home opspilot \
    && install -d -o opspilot -g opspilot /data
COPY --from=kubectl /bin/kubectl /usr/local/bin/kubectl
ENV OPSPILOT_DB=/data/opspilot.db
WORKDIR /data
USER 10001
EXPOSE 8000
HEALTHCHECK CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]
CMD ["opspilot", "serve", "--host", "0.0.0.0", "--port", "8000", "--no-discover-mcp"]
