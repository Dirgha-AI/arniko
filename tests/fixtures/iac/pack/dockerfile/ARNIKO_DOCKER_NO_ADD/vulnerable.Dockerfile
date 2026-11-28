FROM debian:12-slim
ADD app.tar.gz /app
USER app
