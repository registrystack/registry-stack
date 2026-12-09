FROM node:24.22.3-alpine3.23@sha256:3946fb783fdce8a2812136ea694bc95c698c4f4096f3fd18568dc27a8ac389dc AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

FROM alpine:3.23.8@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
ARG FUNCTIONS_HOST_VERSION=development
ENV REGISTRY_FUNCTIONS_VERSION=${FUNCTIONS_HOST_VERSION}
WORKDIR /app
# Keep the package manager and its dependencies in the build stage.
RUN apk add --no-cache --upgrade \
        bash=5.3.3-r1 readline=8.3.1-r0 \
        libncursesw=6.5_p20251123-r0 ncurses-terminfo-base=6.5_p20251123-r0 \
        libstdc++=15.2.0-r2 libgcc=15.2.0-r2 \
        busybox=1.37.0-r31 busybox-binsh=1.37.0-r31 ssl_client=1.37.0-r31 \
        libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 zlib=1.4-r0 \
    && addgroup -g 65532 registry-host \
    && adduser -S -D -H -u 65532 -G registry-host -s /sbin/nologin registry-host
COPY --from=dependencies /usr/local/bin/node /usr/local/bin/node
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json host.mjs static-types.json function-node.sh egress-fetch.mjs ./
ENV REGISTRY_FUNCTIONS_BUNDLE=/run/bundle REGISTRY_FUNCTIONS_LISTEN=127.0.0.1:8300
# The chart and local example can set the workload UID for mounted bundles.
LABEL org.registrystack.runtime.uid="65532" org.registrystack.runtime.gid="65532"
USER 65532
ENTRYPOINT ["/bin/bash", "/app/function-node.sh", "/app/host.mjs"]
