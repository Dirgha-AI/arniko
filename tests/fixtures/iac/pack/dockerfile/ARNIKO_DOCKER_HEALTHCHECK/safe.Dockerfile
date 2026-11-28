FROM debian:12-slim
USER app
HEALTHCHECK CMD curl -f http://localhost/ || exit 1
