FROM node:24.24.0-alpine3.24@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0 AS dependencies
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
ARG FUNCTIONS_HOST_VERSION=development
RUN printf '%s\n' "${FUNCTIONS_HOST_VERSION}" > /app/VERSION

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime-files
# Assemble Node's shared libraries and the CA bundle without the Alpine tools.
# Keep the signed package inventory and distribution identity for scanners.
RUN apk --root /runtime --initdb --no-scripts --no-cache \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories add \
      musl=1.2.6-r3 libgcc=15.2.0-r5 libstdc++=15.2.0-r5 ca-certificates-bundle=20261020-r0 \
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
COPY --chmod=0444 package.json host.mjs migrations.mjs store.mjs static-types.json egress-fetch.mjs ./
COPY --from=dependencies /app/VERSION ./VERSION
ENV REGISTRY_FUNCTIONS_BUNDLE=/run/bundle \
    REGISTRY_FUNCTIONS_LISTEN=127.0.0.1:8300
# The chart and local example can set the workload UID for mounted bundles.
LABEL org.registrystack.runtime.uid="65532" org.registrystack.runtime.gid="65532"
USER 65532
ENTRYPOINT ["/usr/local/bin/node", "--import", "/app/egress-fetch.mjs", "/app/host.mjs"]
CMD []
