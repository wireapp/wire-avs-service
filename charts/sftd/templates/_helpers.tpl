{{/*
Expand the name of the chart.
*/}}
{{- define "sftd.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "sftd.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "sftd.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "sftd.labels" -}}
helm.sh/chart: {{ include "sftd.chart" . }}
{{ include "sftd.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
{{- define "sftd.join-call.labels" -}}
helm.sh/chart: {{ include "sftd.chart" . }}
{{ include "sftd.join-call.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "sftd.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sftd.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "sftd.join-call.selectorLabels" -}}
app.kubernetes.io/name: join-call
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Allow KubeVersion to be overridden. */}}
{{- define "kubeVersion" -}}
  {{- default .Capabilities.KubeVersion.Version .Values.kubeVersionOverride -}}
{{- end -}}

{{/* Get Ingress API Version */}}
{{- define "ingress.apiVersion" -}}
  {{- if and (.Capabilities.APIVersions.Has "networking.k8s.io/v1") (semverCompare ">= 1.19-0" (include "kubeVersion" .)) -}}
      {{- print "networking.k8s.io/v1" -}}
  {{- else if .Capabilities.APIVersions.Has "networking.k8s.io/v1beta1" -}}
    {{- print "networking.k8s.io/v1beta1" -}}
  {{- else -}}
    {{- print "extensions/v1beta1" -}}
  {{- end -}}
{{- end -}}

{{/* Check Ingress stability */}}
{{- define "ingress.isStable" -}}
  {{- eq (include "ingress.apiVersion" .) "networking.k8s.io/v1" -}}
{{- end -}}

{{/* Check Ingress supports pathType */}}
{{/* pathType was added to networking.k8s.io/v1beta1 in Kubernetes 1.18 */}}
{{- define "ingress.supportsPathType" -}}
  {{- or (eq (include "ingress.isStable" .) "true") (and (eq (include "ingress.apiVersion" .) "networking.k8s.io/v1beta1") (semverCompare ">= 1.18-0" (include "kubeVersion" .))) -}}
{{- end -}}

{{- define "ingress.FieldNotAnnotation" -}}
  {{- (semverCompare ">= 1.27-0" (include "kubeVersion" .)) -}}
{{- end -}}

{{/*
Name of the Gateway resource. Uses gateway.name if set, otherwise derives one from the release name.
*/}}
{{- define "sftd.gatewayName" -}}
{{- if .Values.gateway.name -}}
{{ .Values.gateway.name }}
{{- else -}}
{{ include "sftd.fullname" . }}-gateway
{{- end -}}
{{- end -}}

{{/*
Namespace of the Gateway the ListenerSet attaches to. A created Gateway always
lives in the release namespace.
*/}}
{{- define "sftd.gatewayNamespace" -}}
{{- if and .Values.gateway.create .Values.gateway.namespace (ne .Values.gateway.namespace .Release.Namespace) -}}
{{- fail "gateway.namespace only applies with gateway.create: false" -}}
{{- end -}}
{{- .Values.gateway.namespace | default .Release.Namespace -}}
{{- end -}}

{{/*
Hostname of the Gateway's placeholder listener. Unique per Gateway: merged
Gateways conflict on equal port/protocol/hostname, which marks all but the
first Gateway not Accepted. Hashed to fit the 63-character DNS label limit.
*/}}
{{- define "sftd.placeholderHostname" -}}
{{- printf "%s/%s" .Release.Namespace (include "sftd.gatewayName" .) | sha256sum | trunc 32 -}}
.placeholder.invalid
{{- end -}}

{{/*
The address sftd advertises to clients for media, i.e. the argument to -A.
Unset defaults to __SFT_EXT_IP__, which keeps the get-external-ip helper on and
preserves the behaviour of charts that never set mediaIP. Used by both the
rendered command and the placeholder detection below, so the two cannot drift.
*/}}
{{- define "sftd.mediaIp" -}}
{{- default "__SFT_EXT_IP__" .Values.mediaIP -}}
{{- end -}}

{{/*
Whether the rendered command depends on the node's discovered external IP. This
drives whether the get-external-ip init container and its node-read RBAC are
included. True when mediaIP falls back to __SFT_EXT_IP__ because it is unset, or
when it is set to a value embedding the placeholder. Uses contains rather than
eq so an embedded form still counts. Returns "true" or "".
*/}}
{{- define "sftd.usesExternalIp" -}}
{{- if contains "__SFT_EXT_IP__" (include "sftd.mediaIp" .) -}}true{{- end -}}
{{- end -}}

{{/*
The effective mediaIP with each placeholder replaced by the shell variable that
holds it, for use inside the container command. The substitution happens here at
render time rather than with sed in the container, so a discovered address is
only ever expanded inside a quoted shell variable and can never be parsed as
part of a sed expression.
*/}}
{{- define "sftd.mediaIpShell" -}}
{{- $ip := include "sftd.mediaIp" . -}}
{{- $ip = replace "__SFT_EXT_IP__" "${EXTERNAL_IP}" $ip -}}
{{- $ip = replace "__SFT_HOST_IP__" "${HOST_IP}" $ip -}}
{{- $ip = replace "__SFT_POD_IP__" "${POD_IP}" $ip -}}
{{- $ip -}}
{{- end -}}

{{/*
Whether mediaIP resolves to the pod's own address. Under hostNetwork the pod and
host addresses are the same, so both placeholders are equivalent for sftd.
advertiseInternalIp already advertises that address via -B, so combining the two
would advertise one address twice.
*/}}
{{- define "sftd.mediaIpIsPodAddress" -}}
{{- $ip := include "sftd.mediaIp" . -}}
{{- if or (contains "__SFT_POD_IP__" $ip) (contains "__SFT_HOST_IP__" $ip) -}}true{{- end -}}
{{- end -}}

{{/*
The argument of sftd's -P option ("<min>-<max>") from mediaPorts, or "" when
neither bound is set, in which case sftd keeps taking ephemeral ports from the
kernel. Fails the render when only one bound is set or the range is invalid.
*/}}
{{- define "sftd.mediaPortRange" -}}
{{- $ports := .Values.mediaPorts | default dict -}}
{{- $min := $ports.min -}}
{{- $max := $ports.max -}}
{{- if or (not (kindIs "invalid" $min)) (not (kindIs "invalid" $max)) -}}
{{- if or (kindIs "invalid" $min) (kindIs "invalid" $max) -}}
{{- fail "mediaPorts.min and mediaPorts.max must be set together" -}}
{{- end -}}
{{- if not (and (regexMatch "^[0-9]+$" (toString $min)) (regexMatch "^[0-9]+$" (toString $max))) -}}
{{- fail "mediaPorts.min and mediaPorts.max must be port numbers" -}}
{{- end -}}
{{- $min = int64 $min -}}
{{- $max = int64 $max -}}
{{- if or (lt $min 1) (gt $max 65535) (gt $min $max) -}}
{{- fail "mediaPorts must satisfy 1 <= mediaPorts.min <= mediaPorts.max <= 65535" -}}
{{- end -}}
{{- printf "%d-%d" $min $max -}}
{{- end -}}
{{- end -}}

{{/* ListenerSet TLS/ALPN settings. */}}
{{- define "sftd.downstreamTls" -}}
{{- $tls := .Values.gateway.tls -}}
{{- if .Values.gateway.alpn.enabled }}
alpnProtocols:
  {{- range .Values.gateway.alpn.protocols }}
  - {{ . }}
  {{- end }}
{{- end }}
{{- if $tls.enabled }}
{{- if .Values.FIPS_202205_tls_profile }}
# Safe baseline: only the compliance patch may enable TLS 1.3.
minVersion: "1.2"
maxVersion: "1.2"
ciphers:
  - ECDHE-ECDSA-AES128-GCM-SHA256
  - ECDHE-ECDSA-AES256-GCM-SHA384
  - ECDHE-RSA-AES128-GCM-SHA256
  - ECDHE-RSA-AES256-GCM-SHA384
ecdhCurves: [P-256, P-384]
signatureAlgorithms:
  - ecdsa_secp256r1_sha256
  - ecdsa_secp384r1_sha384
  - rsa_pss_rsae_sha256
  - rsa_pss_rsae_sha384
  - rsa_pss_rsae_sha512
{{- else }}
{{- $minVersion := $tls.minVersion | default "" | toString }}
{{- if $minVersion }}
minVersion: {{ $minVersion | quote }}
{{- end }}
{{- if $tls.maxVersion }}
maxVersion: {{ $tls.maxVersion | toString | quote }}
{{- end }}
{{- /* Envoy Gateway rejects ciphers with minVersion 1.3. */}}
{{- if and $tls.ciphers (ne $minVersion "1.3") }}
ciphers: {{ toJson $tls.ciphers }}
{{- end }}
{{- if $tls.ecdhCurves }}
ecdhCurves: {{ toJson $tls.ecdhCurves }}
{{- end }}
{{- if $tls.signatureAlgorithms }}
signatureAlgorithms: {{ toJson $tls.signatureAlgorithms }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
