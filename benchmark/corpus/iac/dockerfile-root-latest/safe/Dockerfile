FROM node:22.11.0-bookworm-slim

WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN npm install -g pnpm@9.12.2 && pnpm install --frozen-lockfile
COPY . .
RUN pnpm build && chown -R 10001:10001 /app

USER 10001
EXPOSE 8080
CMD ["node", "dist/server.js"]
