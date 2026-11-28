FROM node:22-alpine AS base
USER node
ENV API_TOKEN=literal-token-value-here
EXPOSE 8080
WORKDIR /app
COPY . .

FROM base AS final
CMD ["node", "server.js"]
