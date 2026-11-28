FROM node:20 AS build
FROM node:20 AS final
COPY --from=build /app /app
USER app
