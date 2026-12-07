FROM node:lts-alpine as builder

RUN apk add --no-cache python3 py3-pip make g++

WORKDIR /app

ARG HARAKA_VERSION=latest
RUN haraka_archive="$(npm pack --quiet "haraka@${HARAKA_VERSION}")" \
    && tar -xzf "$haraka_archive" --strip-components=1 \
    && rm "$haraka_archive"
RUN npm install --production

ARG PLUGIN_VERSION=latest
RUN npm install "haraka-plugin-wildduck@${PLUGIN_VERSION}"

FROM node:lts-alpine as app

ENV NODE_ENV production

RUN apk add --no-cache tini
RUN apk add --no-cache openssl

WORKDIR /app
COPY --from=builder /app /app

ENTRYPOINT ["/sbin/tini", "--", "node", "haraka.js"]
