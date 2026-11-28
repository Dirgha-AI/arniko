FROM node:20 AS build
FROM node:20 AS build
COPY --from=build /app /app
USER app
