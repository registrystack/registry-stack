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

{{- define "registry-stack.evidenceName" -}}
{{- printf "%s-evidence" (include "registry-stack.fullname" . | trunc 54 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.evidenceOperationName" -}}
{{- printf "%s-evidence-%s" (include "registry-stack.fullname" .) .Values.evidence.operation.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "registry-stack.sessionName" -}}
{{- printf "%s-session" (include "registry-stack.fullname" . | trunc 55 | trimSuffix "-") }}
{{- end }}

{{- define "registry-stack.applicationName" -}}
{{- printf "%s-application" (include "registry-stack.fullname" . | trunc 51 | trimSuffix "-") }}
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
{{- else if or (eq .target "pages") (eq .target "functions") -}}
{{- if not (and $root.Values.application.enabled $root.Values.application.serve) -}}
{{- fail (printf "%s targets %s, which needs the application host served in this release." .owner .target) -}}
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

{{/* Casework's session edge: TLS on the Pod port, passed to Casework on loopback. */}}
{{- define "registry-stack.caseworkSessionEdge" -}}
{{- $port := int .Values.casework.sessionEdge.port }}
{{- $listener := include "registry-stack.envoyTcpListener" (dict "name" "session_tls" "address" "0.0.0.0" "port" $port "cluster" "casework") | fromYaml }}
{{- $tls := dict
  "name" "envoy.transport_sockets.tls"
  "typed_config" (dict
    "@type" "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext"
    "common_tls_context" (dict
      "tls_params" (dict "tls_minimum_protocol_version" "TLSv1_2")
      "tls_certificates" (list (dict
        "certificate_chain" (dict "filename" "/run/casework-edge-tls/tls.crt")
        "private_key" (dict "filename" "/run/casework-edge-tls/tls.key"))))) }}
{{- $chain := index $listener.filter_chains 0 }}
{{- $_ := set $chain "transport_socket" $tls }}
{{- $cluster := include "registry-stack.envoyCluster" (dict "name" "casework" "address" "127.0.0.1" "port" 8100) | fromYaml }}
{{- toJson (dict "static_resources" (dict "listeners" (list $listener) "clusters" (list $cluster))) }}
{{- end }}

{{- define "registry-stack.caseworkEdgeUrl" -}}
{{- printf "https://%s.%s.svc:%d" (include "registry-stack.caseworkName" .) .Release.Namespace (int .Values.casework.sessionEdge.port) -}}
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
