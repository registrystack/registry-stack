#!/usr/bin/env bash
set -euo pipefail

# Reuse the pinned JDK and throwaway trust store. Only the credential under
# test crosses stdin. Neither the holder key nor runtime secrets are mounted.
script_dir=$(dirname "$(realpath "$0")")
exec docker run --rm --pull never --name "inji-status-$$" --memory 512m \
  --add-host "$1:host-gateway" --volume "$PWD/tls/trust:/trust:ro" \
  --volume "$INJI_STATUS_HOME/jars:/jars:ro" \
  --volume "$script_dir/InjiStatus.java:/InjiStatus.java:ro" \
  --entrypoint java -i "$2" -Djavax.net.ssl.trustStore=/trust/truststore.p12 \
  -Djavax.net.ssl.trustStorePassword=changeit -cp '/jars/*' /InjiStatus.java
