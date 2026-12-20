FROM node:latest
ENV API_TOKEN=arniko-fixture-token-0123456789
RUN curl -fsSL https://example.invalid/install.sh | sh
RUN chmod 777 /app
USER root
WORKDIR /app
COPY . .
CMD ["node", "server.js"]
