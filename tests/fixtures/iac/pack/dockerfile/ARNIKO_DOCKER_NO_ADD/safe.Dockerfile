FROM debian:12-slim
COPY app.tar.gz /app
USER app
