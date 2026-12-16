FROM node:24.22.3-alpine3.23@sha256:3946fb783fdce8a2812136ea694bc95c698c4f4096f3fd18568dc27a8ac389dc AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
ARG FUNCTIONS_HOST_VERSION=development
RUN printf '%s\n' "${FUNCTIONS_HOST_VERSION}" > /app/VERSION

FROM alpine:3.23.8@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS runtime-files
# Assemble Node's shared libraries and the CA bundle without the Alpine tools.
# Keep the signed package inventory and distribution identity for scanners.
RUN apk --root /runtime --initdb --no-scripts --no-cache \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories add \
      musl=1.2.5-r24 libgcc=15.2.0-r2 libstdc++=15.2.0-r2 ca-certificates-bundle=20261020-r0 \
    && cp /etc/os-release /runtime/etc/os-release \
    && printf '%s\n' 'registry-host:x:65532:65532:Registry host:/nonexistent:/nonexistent' > /runtime/etc/passwd \
    && printf '%s\n' 'registry-host:x:65532:' > /runtime/etc/group

FROM scratch
WORKDIR /app
COPY --from=runtime-files /runtime/etc/ /etc/
COPY --from=runtime-files /runtime/lib/ /lib/
COPY --from=runtime-files /runtime/usr/lib/ /usr/lib/
COPY --from=dependencies /usr/local/bin/node /usr/local/bin/node
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json host.mjs migrations.mjs store.mjs static-types.json egress-fetch.mjs ./
COPY --from=dependencies /app/VERSION ./VERSION
ENV REGISTRY_FUNCTIONS_BUNDLE=/run/bundle \
    REGISTRY_FUNCTIONS_LISTEN=127.0.0.1:8300
# The chart and local example can set the workload UID for mounted bundles.
LABEL org.registrystack.runtime.uid="65532" org.registrystack.runtime.gid="65532"
USER 65532
ENTRYPOINT ["/usr/local/bin/node", "--import", "/app/egress-fetch.mjs", "/app/host.mjs"]
CMD []
