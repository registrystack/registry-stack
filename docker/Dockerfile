# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# SPDX-License-Identifier: Apache-2.0

# Adopter and development images for the `evidence` and `casework` services.
#
# These are not release evidence. Release images are assembled from
# release/docker with binaries produced outside Docker by
# release/scripts/build-release-binaries.sh under the pinned builder image.
#
# Build from the repository root:
#
#   docker build -f docker/Dockerfile --target evidence -t registry-evidence .
#   docker build -f docker/Dockerfile --target casework -t registry-casework .
#
# cargo-chef turns dependency compilation into an ordinary image layer keyed
# on the manifests and lockfile alone, so registry and CI layer caches
# survive source-only changes. Each binary gets its own recipe, filtered to
# its transitive dependency closure, so a manifest change in an unrelated
# workspace member invalidates none of these images.

ARG SOURCE_DATE_EPOCH=0

# Keep the tag for humans and the digest for reproducible pulls.
FROM rust:1.95-trixie@sha256:f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3 AS chef
# aws-lc-fips-sys needs the same native build tools as the release builder.
RUN rm -f /etc/apt/sources.list.d/debian.sources \
    && printf '%s\n' \
        'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20250810T000000Z trixie main' \
        >/etc/apt/sources.list \
    && apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        cmake=3.31.6-2 \
        golang-go=2:1.24~2 \
        libclang-19-dev=1:19.1.7-3+b1 \
    && cargo install cargo-chef --locked --version 0.1.77
WORKDIR /workspace

# The planner reruns on any source change, but that is cheap: the recipes it
# emits depend only on the manifests and lockfile, so unchanged recipes keep
# the cook layers below cached.
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY products ./products
RUN cargo chef prepare --recipe-path recipe-evidence.json --bin evidence \
    && cargo chef prepare --recipe-path recipe-casework.json --bin casework

FROM chef AS evidence-builder
ARG SOURCE_DATE_EPOCH
COPY --from=planner /workspace/recipe-evidence.json recipe.json
# No --locked here: the bin-filtered recipe carries a lockfile trimmed to the
# closure, which cargo would refuse to reconcile. The final build is --locked.
RUN cargo chef cook --release --recipe-path recipe.json --bin evidence
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY products ./products
ADD --checksum=sha256:e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e https://snapshot.debian.org/archive/debian-security/20261208T173612Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_amd64.deb /workspace/runtime-packages/libc6_2.41-12+deb13u6_amd64.deb
ADD --checksum=sha256:ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30 https://snapshot.debian.org/archive/debian-security/20261208T173612Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_arm64.deb /workspace/runtime-packages/libc6_2.41-12+deb13u6_arm64.deb
ADD --checksum=sha256:0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 https://snapshot.debian.org/archive/debian-security/20261204T051318Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb /workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_amd64.deb
ADD --checksum=sha256:4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56 https://snapshot.debian.org/archive/debian-security/20261204T051318Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_arm64.deb /workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_arm64.deb
ADD --checksum=sha256:8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb https://snapshot.debian.org/archive/debian-security/20261107T075304Z/pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb /workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb
ADD --checksum=sha256:0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff https://snapshot.debian.org/archive/debian-security/20261107T075304Z/pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb /workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb
ADD --checksum=sha256:23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 https://snapshot.debian.org/archive/debian-security/20261124T215723Z/pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb /workspace/runtime-packages/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb
ADD --checksum=sha256:ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08 https://snapshot.debian.org/archive/debian-security/20261124T215723Z/pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb /workspace/runtime-packages/libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb
RUN --mount=type=bind,source=release/scripts/install-runtime-packages.sh,target=/workspace/install-runtime-packages.sh,readonly \
    cargo build --release --locked -p registry-evidence --bin evidence \
    && mkdir -p \
        /workspace/runtime-root/etc/registry-evidence \
        /workspace/runtime-root/var/lib/registry-evidence/audit \
        /workspace/runtime-root/var/lib/registry-evidence/authority \
    && /workspace/install-runtime-packages.sh /workspace/runtime-root /workspace/runtime-packages \
    && chown -R 65532:65532 /workspace/runtime-root/var/lib/registry-evidence \
    && chmod 0700 \
        /workspace/runtime-root/var/lib/registry-evidence/audit \
        /workspace/runtime-root/var/lib/registry-evidence/authority \
    && find /workspace/runtime-root -exec touch -h --date="@${SOURCE_DATE_EPOCH}" {} +

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2 AS evidence

COPY --from=evidence-builder /workspace/runtime-root/ /
COPY --from=evidence-builder /workspace/target/release/evidence /usr/local/bin/evidence
COPY LICENSE /licenses/registry-evidence/LICENSE

WORKDIR /var/lib/registry-evidence

# The runtime file, governed bundle, and secret root are startup-only
# deployment artifacts; mount them read-only under /etc/registry-evidence.
# Point the runtime's audit destination under /var/lib/registry-evidence,
# which is writable by the nonroot user.
EXPOSE 8080

# No HEALTHCHECK: distroless has no shell or curl and the binary has no
# healthcheck subcommand. The service serves GET /health for HTTP probes.
ENTRYPOINT ["/usr/local/bin/evidence"]
CMD ["serve", "--runtime-config", "/etc/registry-evidence/runtime.yaml"]

FROM chef AS casework-builder
ARG SOURCE_DATE_EPOCH
COPY --from=planner /workspace/recipe-casework.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json --bin casework
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY products ./products
ADD --checksum=sha256:e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e https://snapshot.debian.org/archive/debian-security/20261208T173612Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_amd64.deb /workspace/runtime-packages/libc6_2.41-12+deb13u6_amd64.deb
ADD --checksum=sha256:ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30 https://snapshot.debian.org/archive/debian-security/20261208T173612Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_arm64.deb /workspace/runtime-packages/libc6_2.41-12+deb13u6_arm64.deb
ADD --checksum=sha256:0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 https://snapshot.debian.org/archive/debian-security/20261204T051318Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb /workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_amd64.deb
ADD --checksum=sha256:4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56 https://snapshot.debian.org/archive/debian-security/20261204T051318Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_arm64.deb /workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_arm64.deb
ADD --checksum=sha256:8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb https://snapshot.debian.org/archive/debian-security/20261107T075304Z/pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb /workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb
ADD --checksum=sha256:0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff https://snapshot.debian.org/archive/debian-security/20261107T075304Z/pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb /workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb
ADD --checksum=sha256:23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 https://snapshot.debian.org/archive/debian-security/20261124T215723Z/pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb /workspace/runtime-packages/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb
ADD --checksum=sha256:ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08 https://snapshot.debian.org/archive/debian-security/20261124T215723Z/pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb /workspace/runtime-packages/libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb
RUN --mount=type=bind,source=release/scripts/install-runtime-packages.sh,target=/workspace/install-runtime-packages.sh,readonly \
    cargo build --release --locked -p registry-casework --bin casework \
    && mkdir -p \
        /workspace/runtime-root/etc/registry-casework \
        /workspace/runtime-root/var/lib/registry-casework/audit \
    && /workspace/install-runtime-packages.sh /workspace/runtime-root /workspace/runtime-packages \
    && chown -R 65532:65532 /workspace/runtime-root/var/lib/registry-casework \
    && chmod 0700 /workspace/runtime-root/var/lib/registry-casework/audit \
    && find /workspace/runtime-root -exec touch -h --date="@${SOURCE_DATE_EPOCH}" {} +

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2 AS casework

COPY --from=casework-builder /workspace/runtime-root/ /
COPY --from=casework-builder /workspace/target/release/casework /usr/local/bin/casework
COPY LICENSE /licenses/registry-casework/LICENSE

WORKDIR /var/lib/registry-casework
EXPOSE 8100

ENTRYPOINT ["/usr/local/bin/casework"]
CMD ["--runtime-config", "/etc/registry-casework/runtime.yaml", "serve"]
