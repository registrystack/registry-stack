{{- define "registry-stack.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "registry-stack.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "registry-stack.bregName" -}}
{{- printf "%s-breg" (include "registry-stack.fullname" . | trunc 58 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.appKitName" -}}
{{- printf "%s-app-kit" (include "registry-stack.fullname" . | trunc 55 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.operationName" -}}
{{- printf "%s-breg-%s" (include "registry-stack.fullname" . | trunc 26 | trimSuffix "-") .Values.breg.operation.name }}
{{- end }}

{{- define "registry-stack.caseworkName" -}}
{{- printf "%s-casework" (include "registry-stack.fullname" . | trunc 54 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.caseworkOperationName" -}}
{{- printf "%s-casework-%s" (include "registry-stack.fullname" .) .Values.casework.operation.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.coordinatorName" -}}
{{- printf "%s-coordinator" (include "registry-stack.fullname" . | trunc 51 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.coordinatorOperationName" -}}
{{- printf "%s-coordinator-%s" (include "registry-stack.fullname" .) .Values.coordinator.operation.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.messagingName" -}}
{{- printf "%s-messaging" (include "registry-stack.fullname" . | trunc 53 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.messagingOperationName" -}}
{{- printf "%s-messaging-%s" (include "registry-stack.fullname" .) .Values.messaging.operation.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.documentsName" -}}
{{- printf "%s-documents" (include "registry-stack.fullname" . | trunc 53 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.documentsOperationName" -}}
{{- printf "%s-documents-%s" (include "registry-stack.fullname" .) .Values.documents.operation.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.evidenceName" -}}
{{- printf "%s-evidence" (include "registry-stack.fullname" . | trunc 54 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.evidenceOperationName" -}}
{{- printf "%s-evidence-%s" (include "registry-stack.fullname" .) .Values.evidence.operation.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.evidenceOid4vpName" -}}
{{- printf "%s-evidence-oid4vp" (include "registry-stack.fullname" . | trunc 47 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.sessionName" -}}
{{- printf "%s-session" (include "registry-stack.fullname" . | trunc 55 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.applicationName" -}}
{{- printf "%s-application" (include "registry-stack.fullname" . | trunc 51 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.functionsOperationName" -}}
{{- $suffix := printf "-functions-%s" .Values.functions.provided.operation.name -}}
{{- printf "%s%s" (include "registry-stack.fullname" . | trunc (int (sub 63 (len $suffix))) | trimSuffix "-") $suffix }}
{{- end }}

{{- define "registry-stack.functionsOperationMetadata" -}}
name: {{ include "registry-stack.functionsOperationName" . }}
namespace: {{ .Release.Namespace }}
labels:
  {{- include "registry-stack.labels" . | nindent 2 }}
  app.kubernetes.io/component: functions-operation
  registry.stack/operation: provision
  registrystack.org/operation-id: {{ .Values.functions.provided.operation.name | quote }}
{{- end }}

{{- define "registry-stack.functionsDoorEnabled" -}}
{{- if and .Values.application.enabled .Values.application.serve -}}
{{- $manifest := fromJson .Values.functions.manifest -}}
{{- if $manifest.functions -}}true{{- end -}}
{{- end -}}
{{- end }}

{{/* One projected file per handler key. Connection and store credentials
share the host's private directory, so reserve their filenames here. */}}
{{- define "registry-stack.handlerSecretKeys" -}}
{{- $manifest := fromJson (.manifest | default "{}") -}}
{{- $keys := dict -}}
{{- if kindIs "slice" $manifest.functions -}}
  {{- range $handler := $manifest.functions -}}
    {{- if or (not (kindIs "map" $handler)) (and (hasKey $handler "secrets") (not (kindIs "slice" $handler.secrets))) -}}
      {{- fail "functions.manifest: each function's secrets must be an array of names." -}}
    {{- end -}}
    {{- $seen := dict -}}
    {{- range $key := $handler.secrets -}}
      {{- if or (not (kindIs "string" $key)) (not (regexMatch "^[a-z][a-z0-9-]{0,62}$" $key))
                (hasPrefix "connection-" $key) (hasPrefix "service-store" $key) (hasKey $seen $key) -}}
        {{- fail "functions.manifest: use distinct handler secrets of 1 to 63 lowercase letters, digits and hyphens starting with a letter. The connection- and service-store prefixes are reserved." -}}
      {{- end -}}
      {{- $_ := set $seen $key true -}}
      {{- $_ := set $keys $key true -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and .secretName (not $keys) -}}
  {{- fail "Omit functions.secretName when no handler declares secrets." -}}
{{- end -}}
{{- $keys | toJson -}}
{{- end }}

{{/*
A served chart component a one-host relay forwards to, as a dict with the
Service host, the Pod target port and the component label. Fails visibly when
the component is not served in this release.
*/}}
{{- define "registry-stack.oneHostTarget" -}}
{{- $root := .root -}}
{{- $suffix := printf ".%s.svc.cluster.local" $root.Release.Namespace -}}
{{- if eq .target "breg" -}}
{{- if not (and $root.Values.breg.enabled $root.Values.breg.serve) -}}
{{- fail (printf "%s targets breg, which this release does not serve." .owner) -}}
{{- end -}}
{{- dict "host" (printf "%s%s" (include "registry-stack.bregName" $root) $suffix) "port" $root.Values.breg.service.port "podPort" 8080 "component" "breg" | toJson -}}
{{- else if eq .target "casework" -}}
{{- if not (and $root.Values.casework.enabled $root.Values.casework.serve) -}}
{{- fail (printf "%s targets casework, which this release does not serve." .owner) -}}
{{- end -}}
{{- dict "host" (printf "%s%s" (include "registry-stack.caseworkName" $root) $suffix) "port" $root.Values.casework.service.port "podPort" 8100 "component" "casework" | toJson -}}
{{- else if eq .target "coordinator" -}}
{{- if not (and $root.Values.coordinator.enabled $root.Values.coordinator.serve) -}}
{{- fail (printf "%s targets coordinator, which this release does not serve." .owner) -}}
{{- end -}}
{{- dict "host" (printf "%s%s" (include "registry-stack.coordinatorName" $root) $suffix) "port" $root.Values.coordinator.service.port "podPort" 8108 "component" "coordinator" | toJson -}}
{{- else if or (eq .target "pages") (eq .target "functions") -}}
{{- if not (and $root.Values.application.enabled $root.Values.application.serve) -}}
{{- fail (printf "%s targets %s, which needs the application host served in this release." .owner .target) -}}
{{- end -}}
{{- if and (eq .target "functions") (not (include "registry-stack.functionsDoorEnabled" $root)) -}}
{{- fail (printf "%s targets functions, which needs declared functions in the application manifest." .owner) -}}
{{- end -}}
{{- $port := ternary 9200 9300 (eq .target "pages") -}}
{{- dict "host" (printf "%s%s" (include "registry-stack.applicationName" $root) $suffix) "port" $port "podPort" $port "component" "application" | toJson -}}
{{- else -}}
{{- fail (printf "%s names an unknown target %s." .owner .target) -}}
{{- end -}}
{{- end }}

{{/* A static Envoy cluster to one address. */}}
{{- define "registry-stack.envoyCluster" -}}
name: {{ .name }}
type: {{ .type | default "STATIC" }}
connect_timeout: 2s
load_assignment:
  cluster_name: {{ .name }}
  endpoints:
    - lb_endpoints:
        - endpoint:
            address:
              socket_address: {address: {{ .address | quote }}, port_value: {{ .port }}}
{{- end }}

{{/* An Envoy listener that passes TCP to one cluster. */}}
{{- define "registry-stack.envoyTcpListener" -}}
name: {{ .name }}
address:
  socket_address: {address: {{ .address | quote }}, port_value: {{ .port }}}
filter_chains:
  - filters:
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: {{ .name }}
          cluster: {{ .cluster }}
{{- end }}

{{/* Only Session's health routes, for the kubelet. Every other path is 404. */}}
{{- define "registry-stack.sessionHealthListener" -}}
name: health
address:
  socket_address: {address: "0.0.0.0", port_value: 8081}
filter_chains:
  - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: health
          route_config:
            name: health
            virtual_hosts:
              - name: health
                domains: ["*"]
                routes:
                  - match: {path: /readyz}
                    route: {cluster: session_check}
                  - match: {path: /healthz}
                    route: {cluster: session_check}
                  - match: {prefix: /}
                    direct_response: {status: 404}
          http_filters:
            - name: envoy.filters.http.router
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
{{- end }}

{{- define "registry-stack.oneHostContainerSecurityContext" -}}
allowPrivilegeEscalation: false
capabilities:
  drop:
    - ALL
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: {{ .runAsUser }}
runAsGroup: {{ .runAsGroup }}
{{- end }}

{{- define "registry-stack.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
app.kubernetes.io/name: {{ include "registry-stack.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: registry-stack
{{- end }}

{{- define "registry-stack.selectorLabels" -}}
app.kubernetes.io/name: {{ include "registry-stack.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "registry-stack.image" -}}
{{- printf "%s@%s" .repository .digest -}}
{{- end }}

{{- /* Only the serving container changes. Admin jobs continue to use the native image. */ -}}
{{- define "registry-stack.servingCommand" -}}
{{- $native := (index .values .product).image -}}
{{- $common := .values.serviceRuntime -}}
image: {{ include "registry-stack.image" (default $native $common) | quote }}
imagePullPolicy: {{ $native.pullPolicy }}
args:
  {{- if $common }}
  - {{ .product }}
  {{- else if eq .product "evidence" }}
  - serve
  {{- end }}
  - --runtime-config
  - {{ .runtime }}
  {{- if and (not $common) (has .product (list "messaging" "casework")) }}
  - serve
  {{- end }}
{{- end }}

{{- define "registry-stack.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "registry-stack.containerSecurityContext" -}}
allowPrivilegeEscalation: false
capabilities:
  drop:
    - ALL
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
{{- end }}

{{- define "registry-stack.appKitPodSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .Values.appKit.securityContext.runAsUser }}
runAsGroup: {{ .Values.appKit.securityContext.runAsGroup }}
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "registry-stack.appKitContainerSecurityContext" -}}
allowPrivilegeEscalation: false
capabilities:
  drop:
    - ALL
readOnlyRootFilesystem: true
runAsNonRoot: true
runAsUser: {{ .Values.appKit.securityContext.runAsUser }}
runAsGroup: {{ .Values.appKit.securityContext.runAsGroup }}
{{- end }}

{{- define "registry-stack.imagePullSecrets" -}}
{{- with .Values.global.imagePullSecrets }}
imagePullSecrets:
{{- range . }}
  - name: {{ .name }}
{{- end }}
{{- end }}
{{- end }}


{{- define "registry-stack.providedDatabase" -}}
{{- $qualified := printf "%s/%s" .serviceId .name -}}
{{- $prefix := regexReplaceAll "[^A-Za-z0-9]" (trunc 43 $qualified) "_" -}}
{{- printf "db_%s_%s" $prefix (sha256sum $qualified | trunc 16) -}}
{{- end -}}

{{/* Keep explicit mappings byte-stable for existing relay selectors. Only
provided connections override the default credentials.json key. */}}
{{- define "registry-stack.connectionMappings" -}}
{{- $manifest := fromJson (.manifest | default "{}") -}}
{{- $server := .provided -}}
{{- $mappings := dict -}}
{{- range $name, $mapping := .connections -}}
{{- if hasKey $mapping "provided" -}}
{{- $ref := get ($manifest.connections | default dict) $name -}}
{{- if and (kindIs "map" $ref) (eq $ref.kind "tcp") -}}
{{- fail (printf "functions.connections.%s.provided: for postgres connections only." $name) -}}
{{- end -}}
{{- if not $mapping.provided -}}
{{- fail (printf "functions.connections.%s.provided: write boolean true, or omit provided for a mapped connection." $name) -}}
{{- end -}}
{{- if ne (len $mapping) 1 -}}
{{- fail (printf "functions.connections.%s.provided: cannot be combined with other fields." $name) -}}
{{- end -}}
{{- if or (not (kindIs "string" $manifest.serviceId)) (not (regexMatch "^[a-z][a-z0-9_-]{0,63}$" $manifest.serviceId)) -}}
{{- fail "functions.manifest: serviceId is missing or is not a service id. A provided connection takes its database name from it." -}}
{{- end -}}
{{- if not $server.host -}}
{{- fail "functions.provided.host: name the PostgreSQL server that holds provided databases." -}}
{{- end -}}
{{- if not $server.secretName -}}
{{- fail "functions.provided.secretName: name the Kubernetes Secret that holds connection-<name> for each provided connection." -}}
{{- end -}}
{{- $database := include "registry-stack.providedDatabase" (dict "serviceId" $manifest.serviceId "name" $name) -}}
{{- $mapping = dict "host" $server.host "port" $server.port "database" $database
                    "secretName" $server.secretName "caBundleKey" $server.caBundleKey
                    "credentialKey" (printf "connection-%s" $name) -}}
{{- else -}}
{{- include "registry-stack.validateConnectionHost" (dict "host" $mapping.host "path" (printf "functions.connections.%s" $name)) -}}
{{- end -}}
{{- $_ := set $mappings $name $mapping -}}
{{- end -}}
{{- toJson $mappings -}}
{{- end -}}

{{/* The declared service store resolved into the mapped form on the provided
server, or an empty object. Its database comes from the connection part _store;
every other name of the store is service-store. */}}
{{- define "registry-stack.serviceStore" -}}
{{- $manifest := fromJson (.manifest | default "{}") -}}
{{- if hasKey $manifest "store" -}}
{{- $store := $manifest.store -}}
{{- if or (not (kindIs "map" $store)) (ne (len $store) 1) (not (kindIs "slice" $store.collections)) -}}
{{- fail "functions.manifest store must be an object with a collections array." -}}
{{- end -}}
{{- if or (not (kindIs "string" $manifest.serviceId)) (not (regexMatch "^[a-z][a-z0-9_-]{0,63}$" $manifest.serviceId)) -}}
{{- fail "functions.manifest: serviceId is missing or is not a service id. The service store takes its database name from it." -}}
{{- end -}}
{{- $server := .provided | default dict -}}
{{- if not $server.host -}}
{{- fail "store: the service store needs functions.provided.host. Name the PostgreSQL server that holds provided databases." -}}
{{- end -}}
{{- if not $server.secretName -}}
{{- fail "store: the service store needs functions.provided.secretName. Name the Kubernetes Secret that holds the service-store key." -}}
{{- end -}}
{{- if eq (default "" $server.caBundleKey) "service-store" -}}
{{- fail "functions.provided.caBundleKey: use a separate Secret key for the CA bundle, not service-store." -}}
{{- end -}}
{{- $database := include "registry-stack.providedDatabase" (dict "serviceId" $manifest.serviceId "name" "_store") -}}
{{- dict "host" $server.host "port" $server.port "database" $database
         "secretName" $server.secretName "caBundleKey" $server.caBundleKey
         "credentialKey" "service-store" | toJson -}}
{{- else -}}
{{- dict | toJson -}}
{{- end -}}
{{- end -}}

{{- define "registry-stack.connectionRevision" -}}
{{- dict "release" (include "registry-stack.fullname" .root) "name" .name "mapping" .mapping | toJson | sha256sum | trunc 16 -}}
{{- end -}}

{{/* A relay context is root, name and mapping. The service store's also sets
store, so its names never take a connection prefix or label. */}}
{{- define "registry-stack.connectionName" -}}
{{- $stem := printf "%s-conn-%s" (include "registry-stack.fullname" .root) .name -}}
{{- if .store -}}
{{- $stem = printf "%s-service-store" (include "registry-stack.fullname" .root) -}}
{{- end -}}
{{- printf "%s-%s" ($stem | trunc 46 | trimSuffix "-") (include "registry-stack.connectionRevision" .) -}}
{{- end -}}

{{- define "registry-stack.connectionSelector" -}}
{{ include "registry-stack.selectorLabels" (dict "Chart" .root.Chart "Release" .root.Release "Values" .root.Values "component" "connection") }}
{{- if .store }}
registrystack.org/store: "true"
{{- else }}
registrystack.org/connection: {{ .name | quote }}
{{- end }}
registrystack.org/connection-revision: {{ include "registry-stack.connectionRevision" . | quote }}
{{- end -}}

{{- define "registry-stack.connectionsConfigData" -}}
{{- $root := .root -}}
{{- $manifest := fromJson ($root.Values.functions.manifest | default "{}") -}}
{{- $declared := $manifest.connections | default dict -}}
{{- $config := dict -}}
{{- range $name, $mapping := .mappings -}}
{{- if hasKey $declared $name -}}
{{- $kind := (get $declared $name).kind -}}
{{- $service := include "registry-stack.connectionName" (dict "root" $root "name" $name "mapping" $mapping) -}}
{{- $info := dict "kind" $kind "host" $service "port" 15432 -}}
{{- if eq $kind "postgres" -}}
{{- $_ := set $info "database" $mapping.database -}}
{{- $_ := set $info "serverName" $mapping.host -}}
{{- with $mapping.caBundleKey -}}
{{- $_ := set $info "caBundleFile" (printf "/run/secrets/functions/connection-%s-ca.pem" $name) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $config (printf "%s.json" $name) (toJson $info) -}}
{{- end -}}
{{- end -}}
{{- $store := include "registry-stack.serviceStore" $root.Values.functions | fromJson -}}
{{- if $store -}}
{{- /* No .json suffix, so no connection's file can share its path. */ -}}
{{- $service := include "registry-stack.connectionName" (dict "root" $root "name" "service-store" "mapping" $store "store" true) -}}
{{- $info := dict "kind" "postgres" "host" $service "port" 15432 "database" $store.database "serverName" $store.host -}}
{{- with $store.caBundleKey -}}
{{- $_ := set $info "caBundleFile" "/run/secrets/functions/service-store-ca.pem" -}}
{{- end -}}
{{- $_ := set $config "service-store" (toJson $info) -}}
{{- end -}}
{{- toJson $config -}}
{{- end -}}

{{- define "registry-stack.connectionsConfigName" -}}
{{- $name := include "registry-stack.applicationName" .root -}}
{{- $data := include "registry-stack.connectionsConfigData" . | fromJson -}}
{{- $revision := dict "application" $name "data" $data "mappings" .mappings | toJson | sha256sum | trunc 16 -}}
{{- printf "%s-connections-%s" ($name | trunc 34 | trimSuffix "-") $revision -}}
{{- end -}}


{{- define "registry-stack.validateConnectionHost" -}}
{{- $blockedLiteralIPv6 := false -}}
{{- if contains ":" .host -}}
{{- $expanded := include "registry-stack.expandConnectionIPv6" .host -}}
{{- $blockedLiteralIPv6 = regexMatch "^((0000:){6}|(0000:){5}(fffe|ffff):|(0000:){4}ffff:0000:|0064:ff9b:|2002:|fd00:0ec2:|fe[89ab][0-9a-f]:|ff[0-9a-f]{2}:)" $expanded -}}
{{- end -}}
{{- if or (regexMatch "^(0[.]|127[.]|169[.]254[.]|22[4-9][.]|23[0-9][.]|24[0-9][.]|25[0-5][.])" .host)
          (has .host (list "100.100.100.200" "168.63.129.16"))
          $blockedLiteralIPv6
          (regexMatch "(^|[.])localhost$|^metadata[.]|^metadata$" .host) -}}
{{- fail (printf "%s.host: use a destination outside loopback, link-local and metadata ranges." .path) -}}
{{- end -}}
{{- end -}}

{{/* Expand a schema-checked IPv6 literal before comparing its leading groups. */}}
{{- define "registry-stack.expandConnectionIPv6" -}}
{{- $groups := splitList ":" . -}}
{{- $halves := splitList "::" . -}}
{{- if eq (len $halves) 2 -}}
  {{- $left := list -}}
  {{- $right := list -}}
  {{- with first $halves -}}
    {{- $left = splitList ":" . -}}
  {{- end -}}
  {{- with last $halves -}}
    {{- $right = splitList ":" . -}}
  {{- end -}}
  {{- $groups = $left -}}
  {{- range until (int (sub 8 (add (len $left) (len $right)))) -}}
    {{- $groups = append $groups "0" -}}
  {{- end -}}
  {{- $groups = concat $groups $right -}}
{{- end -}}
{{- $expanded := list -}}
{{- range $groups -}}
  {{- $expanded = append $expanded (printf "%04s" .) -}}
{{- end -}}
{{- join ":" $expanded -}}
{{- end -}}

{{- define "registry-stack.functionEgressName" -}}
{{- $stem := include "registry-stack.fullname" . -}}
{{- if gt (len $stem) 47 -}}
{{- $identity := list .Release.Namespace .Release.Name $stem | toJson | sha256sum | trunc 16 -}}
{{- $stem = printf "%s-%s" ($stem | trunc 30 | trimSuffix "-") $identity -}}
{{- end -}}
{{- printf "%s-function-egress" $stem -}}
{{- end -}}
