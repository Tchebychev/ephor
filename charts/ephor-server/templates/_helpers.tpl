{{/*
Expand the name of the chart.
*/}}
{{- define "ephor-server.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "ephor-server.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "ephor-server.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "ephor-server.labels" -}}
helm.sh/chart: {{ include "ephor-server.chart" . }}
{{ include "ephor-server.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Base selector labels.
*/}}
{{- define "ephor-server.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ephor-server.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
ServiceAccount name.
*/}}
{{- define "ephor-server.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "ephor-server.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Resolve OCI image reference honoring global.imageRegistry override for air-gapped mirrors.
*/}}
{{- define "ephor-server.image" -}}
{{- $registry := .Values.global.imageRegistry | default .Values.image.registry -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" (trimSuffix "/" $registry) .Values.image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end -}}

{{/*
Resolve dedicated opt-in ephor-scanner OCI image reference honoring global.imageRegistry override.
*/}}
{{- define "ephor-server.scannerImage" -}}
{{- $registry := .Values.global.imageRegistry | default .Values.scanner.image.registry -}}
{{- $tag := .Values.scanner.image.tag | default .Chart.AppVersion -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" (trimSuffix "/" $registry) .Values.scanner.image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .Values.scanner.image.repository $tag -}}
{{- end -}}
{{- end -}}

{{/*
Resolve dev-only bundled PostgreSQL image honoring global.imageRegistry override.
*/}}
{{- define "ephor-server.devPostgresImage" -}}
{{- $registry := .Values.global.imageRegistry | default .Values.postgresql.devBundled.image.registry -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" (trimSuffix "/" $registry) .Values.postgresql.devBundled.image.repository .Values.postgresql.devBundled.image.tag -}}
{{- else -}}
{{- printf "%s:%s" .Values.postgresql.devBundled.image.repository .Values.postgresql.devBundled.image.tag -}}
{{- end -}}
{{- end -}}

{{/*
Render merged imagePullSecrets from global.imagePullSecrets and imagePullSecrets.
*/}}
{{- define "ephor-server.imagePullSecrets" -}}
{{- $secrets := concat (.Values.global.imagePullSecrets | default list) (.Values.imagePullSecrets | default list) -}}
{{- if $secrets }}
imagePullSecrets:
{{- range $secrets }}
{{- if kindIs "string" . }}
  - name: {{ . | quote }}
{{- else }}
  - name: {{ .name | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
Resolve Kubernetes Secret name holding application secrets.
*/}}
{{- define "ephor-server.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "ephor-server.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
Resolve Kubernetes Secret name and key for DATABASE_URL.
*/}}
{{- define "ephor-server.databaseSecretName" -}}
{{- if .Values.postgresql.existingSecret -}}
{{- .Values.postgresql.existingSecret -}}
{{- else if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "ephor-server.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "ephor-server.databaseSecretKey" -}}
{{- if .Values.postgresql.existingSecret -}}
{{- .Values.postgresql.existingSecretKey | default "DATABASE_URL" -}}
{{- else if .Values.secrets.existingSecret -}}
{{- .Values.secrets.databaseUrlKey | default "DATABASE_URL" -}}
{{- else -}}
DATABASE_URL
{{- end -}}
{{- end -}}

{{/*
Determine whether chart should render its own managed Secret object.
*/}}
{{- define "ephor-server.createManagedSecret" -}}
{{- if and (not .Values.secrets.existingSecret) (or (not .Values.postgresql.existingSecret) .Values.secrets.encryptionKey .Values.secrets.encryptionKeys .Values.secrets.bootstrapAdminPassword .Values.postgresql.devBundled.enabled) -}}
true
{{- end -}}
{{- end -}}

{{/*
Effective dev-only PostgreSQL password.
*/}}
{{- define "ephor-server.devPostgresPassword" -}}
{{- .Values.postgresql.devBundled.password | default "ephor-dev-bundled-only" -}}
{{- end -}}

{{/*
Determine whether extraCaCerts volume is configured.
*/}}
{{- define "ephor-server.hasExtraCaCerts" -}}
{{- if or .Values.extraCaCerts.configMapName .Values.extraCaCerts.secretName -}}
true
{{- end -}}
{{- end -}}

{{/*
Common environment variables shared across api, worker, and standalone containers.
*/}}
{{- define "ephor-server.commonEnv" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "ephor-server.databaseSecretName" . }}
      key: {{ include "ephor-server.databaseSecretKey" . }}
- name: EPHOR_METRICS_BIND
  value: {{ if .Values.metrics.enabled }}{{ printf "0.0.0.0:%d" (int .Values.metrics.port) | quote }}{{ else }}"none"{{ end }}
- name: EPHOR_BOOTSTRAP_ORG_SLUG
  value: {{ .Values.config.bootstrapOrgSlug | quote }}
- name: EPHOR_BOOTSTRAP_ORG_NAME
  value: {{ .Values.config.bootstrapOrgName | quote }}
- name: EPHOR_ENABLE_SWAGGER_UI
  value: {{ .Values.config.enableSwaggerUi | quote }}
- name: EPHOR_LOCAL_AUTH_ENABLED
  value: {{ .Values.config.localAuthEnabled | quote }}
- name: EPHOR_BREAK_GLASS_ENABLED
  value: {{ .Values.config.breakGlassEnabled | quote }}
- name: EPHOR_SESSION_COOKIE_SECURE
  value: {{ .Values.config.sessionCookieSecure | quote }}
- name: EPHOR_MAX_DB_CONNECTIONS
  value: {{ .Values.config.maxDbConnections | quote }}
- name: EPHOR_MAX_INGESTION_BYTES
  value: {{ .Values.config.maxIngestionBytes | quote }}
- name: EPHOR_WORKER_POLL_INTERVAL_MS
  value: {{ .Values.config.workerPollIntervalMs | quote }}
- name: EPHOR_WORKER_LEASE_TIMEOUT_SECS
  value: {{ .Values.config.workerLeaseTimeoutSecs | quote }}
- name: EPHOR_RETENTION_SWEEP_INTERVAL_SECS
  value: {{ .Values.config.retentionSweepIntervalSecs | quote }}
- name: RUST_LOG
  value: {{ .Values.config.logLevel | quote }}
{{- if .Values.config.publicBaseUrl }}
- name: EPHOR_PUBLIC_BASE_URL
  value: {{ .Values.config.publicBaseUrl | quote }}
{{- end }}
{{- if .Values.config.outboundAllowedCidrs }}
- name: EPHOR_OUTBOUND_ALLOWED_CIDRS
  value: {{ .Values.config.outboundAllowedCidrs | quote }}
{{- end }}
{{- if .Values.config.outboundAllowedHosts }}
- name: EPHOR_OUTBOUND_ALLOWED_HOSTS
  value: {{ .Values.config.outboundAllowedHosts | quote }}
{{- end }}
{{- if .Values.config.otelExporterOtlpEndpoint }}
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: {{ .Values.config.otelExporterOtlpEndpoint | quote }}
{{- end }}
{{- if .Values.config.proxy.httpsProxy }}
- name: HTTPS_PROXY
  value: {{ .Values.config.proxy.httpsProxy | quote }}
{{- end }}
{{- if .Values.config.proxy.httpProxy }}
- name: HTTP_PROXY
  value: {{ .Values.config.proxy.httpProxy | quote }}
{{- end }}
{{- if .Values.config.proxy.noProxy }}
- name: NO_PROXY
  value: {{ .Values.config.proxy.noProxy | quote }}
{{- end }}
{{- if include "ephor-server.hasExtraCaCerts" . }}
- name: EPHOR_EXTRA_CA_CERTS
  value: {{ printf "%s/%s" (trimSuffix "/" .Values.extraCaCerts.mountPath) .Values.extraCaCerts.key | quote }}
{{- end }}
{{- if or .Values.secrets.existingSecret .Values.secrets.encryptionKey }}
- name: EPHOR_ENCRYPTION_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "ephor-server.secretName" . }}
      key: {{ .Values.secrets.encryptionKeyKey | default "EPHOR_ENCRYPTION_KEY" }}
      optional: {{ not (ne .Values.secrets.encryptionKey "") }}
{{- end }}
{{- if or .Values.secrets.existingSecret .Values.secrets.encryptionKeys }}
- name: EPHOR_ENCRYPTION_KEYS
  valueFrom:
    secretKeyRef:
      name: {{ include "ephor-server.secretName" . }}
      key: {{ .Values.secrets.encryptionKeysKey | default "EPHOR_ENCRYPTION_KEYS" }}
      optional: true
{{- end }}
{{- if .Values.secrets.bootstrapAdminEmail }}
- name: EPHOR_BOOTSTRAP_ADMIN_EMAIL
  value: {{ .Values.secrets.bootstrapAdminEmail | quote }}
- name: EPHOR_BOOTSTRAP_ADMIN_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "ephor-server.secretName" . }}
      key: {{ .Values.secrets.bootstrapAdminPasswordKey | default "EPHOR_BOOTSTRAP_ADMIN_PASSWORD" }}
      optional: {{ not (ne .Values.secrets.bootstrapAdminPassword "") }}
{{- end }}
{{- end -}}

{{/*
Extra CA certificate volumeMounts snippet.
*/}}
{{- define "ephor-server.extraCaVolumeMounts" -}}
{{- if include "ephor-server.hasExtraCaCerts" . }}
volumeMounts:
  - name: extra-ca-certs
    mountPath: {{ .Values.extraCaCerts.mountPath | quote }}
    readOnly: true
{{- end }}
{{- end -}}

{{/*
Extra CA certificate volumes snippet.
*/}}
{{- define "ephor-server.extraCaVolumes" -}}
{{- if include "ephor-server.hasExtraCaCerts" . }}
volumes:
  - name: extra-ca-certs
{{- if .Values.extraCaCerts.configMapName }}
    configMap:
      name: {{ .Values.extraCaCerts.configMapName | quote }}
{{- else if .Values.extraCaCerts.secretName }}
    secret:
      secretName: {{ .Values.extraCaCerts.secretName | quote }}
{{- end }}
{{- end }}
{{- end -}}
