# A minimal image for these tests. release/docker/Dockerfile.registry-compact
# builds the serving image. build.sh supplies a tar stream with the Linux runtime libraries.
FROM scratch
COPY runtime/ /
COPY --chmod=0555 compact /usr/local/bin/service-runtime
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/service-runtime"]
