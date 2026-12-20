FROM node:22.13.0-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm ci --omit=dev
COPY . .
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s CMD ["node", "-e", "fetch('http://127.0.0.1:8080/health').then((r) => process.exit(r.ok ? 0 : 1))"]
CMD ["node", "server.js"]
