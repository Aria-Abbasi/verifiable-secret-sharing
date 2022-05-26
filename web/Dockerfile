# syntax=docker/dockerfile:1
FROM node:24.11.0-alpine AS build
WORKDIR /app
COPY ts/vss-sdk ./ts/vss-sdk
COPY web ./web
WORKDIR /app/web
RUN npm ci --no-audit --no-fund
RUN npm run build

FROM nginx:1.27.3-alpine AS runtime
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/web/dist /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=5s \
    CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
