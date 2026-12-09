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

{{- define "registry-stack.functionsDoorEnabled" -}}
{{- if and .Values.application.enabled .Values.application.serve -}}
{{- $manifest := fromJson .Values.functions.manifest -}}
{{- if $manifest.functions -}}true{{- end -}}
{{- end -}}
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


{{- define "registry-stack.connectionRevision" -}}
{{- dict "release" (include "registry-stack.fullname" .root) "name" .name "mapping" .mapping | toJson | sha256sum | trunc 16 -}}
{{- end -}}

{{- define "registry-stack.connectionName" -}}
{{- $stem := printf "%s-conn-%s" (include "registry-stack.fullname" .root) .name -}}
{{- printf "%s-%s" ($stem | trunc 46 | trimSuffix "-") (include "registry-stack.connectionRevision" .) -}}
{{- end -}}

{{- define "registry-stack.connectionSelector" -}}
{{ include "registry-stack.selectorLabels" (dict "Chart" .root.Chart "Release" .root.Release "Values" .root.Values "component" "connection") }}
registrystack.org/connection: {{ .name | quote }}
registrystack.org/connection-revision: {{ include "registry-stack.connectionRevision" . | quote }}
{{- end -}}

{{- define "registry-stack.connectionsConfigName" -}}
{{- $name := include "registry-stack.applicationName" . -}}
{{- $revision := dict "application" $name "mappings" .Values.functions.connections | toJson | sha256sum | trunc 16 -}}
{{- printf "%s-connections-%s" ($name | trunc 34 | trimSuffix "-") $revision -}}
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
