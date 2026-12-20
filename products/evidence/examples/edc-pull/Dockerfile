FROM gradle:9.6.1-jdk21@sha256:a91a96d5f8530b4a6766f6502f563510bb5df157dc864ef50659c4214611a3d9 AS build
WORKDIR /build
ADD --checksum=sha256:987cb111afa63311ddbeed800ed97a95ee788c74afafb30ada6f3f881dd3fc37 https://codeload.github.com/eclipse-edc/Samples/tar.gz/eb81f5d7c65865ee00719757e4d43a6da6edb014 samples.tgz
RUN tar -xzf samples.tgz --strip-components=1 && \
    gradle --no-daemon --max-workers=2 \
      :transfer:transfer-00-prerequisites:connector:shadowJar \
      :transfer:transfer-03-consumer-pull:provider-proxy-data-plane:shadowJar

FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
COPY --from=build /opt/java/openjdk /opt/java/openjdk
WORKDIR /probe
COPY --from=build /build/transfer/transfer-00-prerequisites/connector/build/libs/connector.jar consumer.jar
COPY --from=build /build/transfer/transfer-03-consumer-pull/provider-proxy-data-plane/build/libs/connector.jar provider.jar
COPY --from=build /build/transfer/transfer-00-prerequisites/resources/configuration/consumer-configuration.properties consumer.properties
COPY --from=build /build/transfer/transfer-03-consumer-pull/resources/configuration/provider.properties provider.properties
COPY --from=build /build/transfer/transfer-01-negotiation/resources/*.json ./
COPY --from=build /build/transfer/transfer-03-consumer-pull/resources/start-transfer.json .
COPY test_pull.py .
USER 65534:65534
CMD ["python", "-I", "test_pull.py"]
