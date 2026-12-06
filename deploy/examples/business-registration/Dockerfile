FROM node:24.22.3@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY host.mjs static-types.json function-node.sh egress-fetch.mjs ./
ENV REGISTRY_FUNCTIONS_BUNDLE=/run/bundle REGISTRY_FUNCTIONS_LISTEN=127.0.0.1:8300
USER node
ENTRYPOINT ["/bin/bash", "/app/function-node.sh", "/app/host.mjs"]
