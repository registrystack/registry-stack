FROM node:24.22.3@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54
ARG FUNCTIONS_HOST_VERSION=development
ENV REGISTRY_FUNCTIONS_VERSION=${FUNCTIONS_HOST_VERSION}
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY host.mjs static-types.json function-node.sh egress-fetch.mjs ./
ENV REGISTRY_FUNCTIONS_BUNDLE=/run/bundle REGISTRY_FUNCTIONS_LISTEN=127.0.0.1:8300
# The chart and local example can set the workload UID for mounted bundles.
LABEL org.registrystack.runtime.uid="65532" org.registrystack.runtime.gid="65532"
RUN groupadd --gid 65532 registry-host && \
    useradd -K UID_MAX=65532 --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin registry-host
USER 65532
ENTRYPOINT ["/bin/bash", "/app/function-node.sh", "/app/host.mjs"]
