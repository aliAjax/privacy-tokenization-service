package catalog

// Catalog contains stable metadata for API resources and audit dimensions.
type Field struct {
	Name        string
	Sensitive   bool
	Required    bool
	Description string
}
type Resource struct {
	Name    string
	Version string
	Fields  []Field
}

var Resources = []Resource{
	{Name: "tenant", Version: "v1", Fields: []Field{{"id", false, true, "tenant identifier"}, {"name", false, true, "display name"}, {"active", false, true, "lifecycle flag"}}},
	{Name: "namespace", Version: "v1", Fields: []Field{{"id", false, true, "namespace identifier"}, {"tenant_id", false, true, "owner"}, {"frozen", false, true, "incident freeze"}}},
	{Name: "policy", Version: "v1", Fields: []Field{{"id", false, true, "policy identifier"}, {"algorithm", false, true, "token algorithm"}, {"reversible", false, true, "decryptability"}, {"key_id", false, true, "key reference"}}},
	{Name: "token", Version: "v1", Fields: []Field{{"id", false, true, "token identifier"}, {"digest", false, true, "blind digest"}, {"status", false, true, "lifecycle status"}, {"value", true, false, "never logged"}}},
	{Name: "detokenization_request", Version: "v1", Fields: []Field{{"id", false, true, "request identifier"}, {"purpose", false, true, "business purpose"}, {"approver", false, true, "second actor"}}},
	{Name: "batch_job", Version: "v1", Fields: []Field{{"id", false, true, "job identifier"}, {"progress", false, true, "processed count"}, {"errors", true, false, "redacted failures"}}},
	{Name: "incident", Version: "v1", Fields: []Field{{"id", false, true, "incident identifier"}, {"reason", false, true, "freeze reason"}, {"frozen", false, true, "state"}}},
}

func ResourceNames() []string {
	return []string{"tenant", "namespace", "policy", "field-profile", "key", "token", "detokenization-request", "batch-job", "incident"}
}
func SensitiveFields(resource string) []string {
	for _, r := range Resources {
		if r.Name == resource {
			o := []string{}
			for _, f := range r.Fields {
				if f.Sensitive {
					o = append(o, f.Name)
				}
			}
			return o
		}
	}
	return nil
}
func RequiredFields(resource string) []string {
	for _, r := range Resources {
		if r.Name == resource {
			o := []string{}
			for _, f := range r.Fields {
				if f.Required {
					o = append(o, f.Name)
				}
			}
			return o
		}
	}
	return nil
}
func HasResource(resource string) bool {
	for _, r := range Resources {
		if r.Name == resource {
			return true
		}
	}
	return false
}
func FieldDescription(resource, field string) string {
	for _, r := range Resources {
		if r.Name == resource {
			for _, f := range r.Fields {
				if f.Name == field {
					return f.Description
				}
			}
		}
	}
	return ""
}
func APIRoute(resource string) string { return "/api/v1/" + resource + "s" }
func MethodAllowed(resource, method string) bool {
	switch resource {
	case "token":
		return method == "POST"
	case "policy", "namespace", "incident":
		return method == "GET" || method == "POST"
	default:
		return method == "GET"
	}
}
func AuditAction(resource, verb string) string { return resource + "." + verb }
func Version(resource string) string {
	for _, r := range Resources {
		if r.Name == resource {
			return r.Version
		}
	}
	return ""
}
func PolicyAlgorithms() []string {
	return []string{"random", "deterministic", "format_preserving", "hmac"}
}
func CharsetNames() []string { return []string{"digits", "ascii", "alphanumeric", "phone", "iban"} }
func PurposeNames() []string { return []string{"support", "fraud_review", "migration", "break_glass"} }
func StatusNames() []string {
	return []string{"active", "revoked", "frozen", "completed", "partial", "failed"}
}
func HealthChecks() []string {
	return []string{"memory_store", "key_provider", "policy_engine", "audit_sink"}
}
func HeaderNames() []string {
	return []string{"X-Request-ID", "Idempotency-Key", "X-Actor", "X-Purpose"}
}
func ErrorCodes() []string {
	return []string{"invalid_request", "not_found", "unauthorized", "expired", "revoked", "frozen", "collision", "internal"}
}
func MetricNames() []string {
	return []string{"tokenize_total", "detokenize_total", "batch_items_total", "policy_denied_total", "key_rotation_total"}
}
func EventNames() []string {
	return []string{"tokenize", "detokenize_request", "detokenize", "revoke", "rotate", "freeze"}
}
func DefaultTTLHours() int      { return 1 }
func MaxBatchItems() int        { return 10000 }
func MaxRequestBytes() int64    { return 1 << 20 }
func MaxPurposeLength() int     { return 128 }
func MaxNamespaceLength() int   { return 64 }
func MaxPolicyLength() int      { return 64 }
func MaxTokenLength() int       { return 256 }
func MinKeyBytes() int          { return 32 }
func APIName() string           { return "privacy-tokenization-service" }
func APIVersion() string        { return "v1" }
func BuildTag() string          { return "enterprise" }
func ComplianceProfile() string { return "PCI-DSS-like" }
func EncryptionMode() string    { return "AES-256-GCM" }
func DigestMode() string        { return "SHA-256" }
func KMSMode() string           { return "memory-development-only" }
func BackupMode() string        { return "encrypted-snapshot" }
func LeaseMode() string         { return "fencing-token" }
func AuthorizationMode() string { return "two-person" }
func AuditMode() string         { return "append-only-hmac" }
func RotationWindow() string    { return "old-version-read-only" }
func IncidentMode() string      { return "namespace-freeze" }
func BatchMode() string         { return "streaming-chunked" }
func IdempotencyMode() string   { return "key-plus-digest" }
func CollisionMode() string     { return "unique-domain" }
func UnicodeMode() string       { return "UTF-8-validated" }
func LuhnMode() string          { return "ISO-7812" }
func RateLimitMode() string     { return "per-namespace-minute" }
func RedactionMode() string     { return "never-plaintext" }
func RecoveryMode() string      { return "retryable" }
func TransportMode() string     { return "REST-plus-gRPC-contract" }
func StorageMode() string       { return "repository-port" }
func WorkerMode() string        { return "context-cancelable" }
func ObservabilityMode() string { return "structured-audit" }
func SecurityMode() string      { return "least-privilege" }
func DeploymentMode() string    { return "docker-kubernetes" }
func ConfigMode() string        { return "environment" }
func TestMode() string          { return "unit-integration-contract" }
func DocumentationMode() string { return "openapi-protobuf" }
func ReadinessMode() string     { return "dependency-aware" }
func ShutdownMode() string      { return "graceful-timeout" }
func ResourceCount() int        { return len(Resources) }
func FieldCount() int {
	n := 0
	for _, r := range Resources {
		n += len(r.Fields)
	}
	return n
}
