# hyperbeam for test/bench. Its UDP addon (udx-native) has no musl build, so
# it runs in this glibc sidecar, sharing a bench node's network namespace.
FROM node:22-slim
RUN apt-get update && apt-get install -y --no-install-recommends procps && \
    rm -rf /var/lib/apt/lists/* && \
    npm install -g --omit=dev hyperbeam@4.0.1 hyperdht@6.37.0 && npm cache clean --force
ENV NODE_PATH=/usr/local/lib/node_modules
COPY hyperdht.js /hyperdht.js
