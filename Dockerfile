FROM node:24-alpine AS ui
WORKDIR /ui
ENV NEXT_TELEMETRY_DISABLED=1
COPY web/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/app app
COPY web/next.config.mjs .
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001 /data
COPY backend backend
COPY migrations migrations
COPY --from=ui /ui/out web/out
USER 10001
ENV DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1
CMD ["uvicorn","backend.main:app","--host","0.0.0.0","--port","8080","--no-access-log","--no-proxy-headers"]
