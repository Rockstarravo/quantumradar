package contracts

import "time"

// AssetRequest registers an expected asset.
type AssetRequest struct {
	Kind             string `json:"kind"`
	Namespace        string `json:"namespace"`
	ExternalIdentity string `json:"externalIdentity"`
	DisplayHandle    string `json:"displayHandle"`
}

// DecodeAsset strictly decodes and validates an asset registration.
func DecodeAsset(data []byte) (AssetRequest, error) {
	var v AssetRequest
	if _, err := decode(data, []string{"kind", "namespace", "externalIdentity", "displayHandle"}, &v); err != nil {
		return v, err
	}
	if !oneOf(v.Kind, "host", "repository") || !validToken(v.Namespace) || !validToken(v.ExternalIdentity) || !ValidDisplayName(v.DisplayHandle) {
		return v, invalid("asset fields out of bounds")
	}
	return v, nil
}

// ScopeRequest is one revision of an asset's expected scope.
type ScopeRequest struct {
	Revision        int64    `json:"revision"`
	SelectorHandles []string `json:"selectorHandles"`
	Detectors       []string `json:"detectors"`
	FreshnessHours  int64    `json:"freshnessHours"`
	ScanHours       int      `json:"scanHours,omitempty"`
	DailyUTC        string   `json:"dailyUTC,omitempty"`
}

func validTokens(list []string) bool {
	if list == nil || len(list) > 100 {
		return false
	}
	for _, s := range list {
		if !validToken(s) {
			return false
		}
	}
	return true
}

// ValidSchedule preserves the legacy policy when no interval is specified.
func ValidSchedule(hours, freshness int, daily string) bool {
	switch hours {
	case 0:
		return daily == ""
	case 1, 6, 12, 24, 168:
		if freshness != hours+(hours+3)/4 {
			return false
		}
		if daily == "" {
			return true
		}
		_, err := time.Parse("15:04", daily)
		return hours == 24 && len(daily) == 5 && err == nil
	default:
		return false
	}
}

// DecodeScope strictly decodes and validates a scope revision.
func DecodeScope(data []byte) (ScopeRequest, error) {
	var v ScopeRequest
	if _, err := decode(data, []string{"revision", "selectorHandles", "detectors", "freshnessHours"}, &v); err != nil {
		return v, err
	}
	if !upTo(v.Revision, 100000000) || !validTokens(v.SelectorHandles) || !validTokens(v.Detectors) || !upTo(v.FreshnessHours, 8760) {
		return v, invalid("scope fields out of bounds")
	}
	if !ValidSchedule(v.ScanHours, int(v.FreshnessHours), v.DailyUTC) {
		return v, invalid("invalid schedule")
	}
	return v, nil
}

// CollectorStatusRequest changes a collector's status.
type CollectorStatusRequest struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reasonCode"`
}

// DecodeCollectorStatus strictly decodes and validates a status change.
func DecodeCollectorStatus(data []byte) (CollectorStatusRequest, error) {
	var v CollectorStatusRequest
	if _, err := decode(data, []string{"status", "reasonCode"}, &v); err != nil {
		return v, err
	}
	if !oneOf(v.Status, "active", "suspended", "revoked") || !validToken(v.ReasonCode) {
		return v, invalid("collector status fields out of bounds")
	}
	return v, nil
}

// AssignmentRequest sets how long a collector may scan an asset.
type AssignmentRequest struct {
	ExpiresAt *string `json:"expiresAt"`
}

// DecodeAssignment strictly decodes an assignment. It returns the parsed
// expiry, nil for an open-ended assignment.
func DecodeAssignment(data []byte) (*time.Time, error) {
	var v AssignmentRequest
	if _, err := decode(data, []string{"expiresAt"}, &v); err != nil {
		return nil, err
	}
	if v.ExpiresAt == nil {
		return nil, nil
	}
	t, ok := validTime(*v.ExpiresAt)
	if !ok {
		return nil, invalid("assignment expiry out of bounds")
	}
	return &t, nil
}

// RenewalRequest carries a CSR for a collector's next key.
type RenewalRequest struct {
	CSR string `json:"csr"`
}

// DecodeRenewal strictly decodes a renewal request.
func DecodeRenewal(data []byte) (RenewalRequest, error) {
	var v RenewalRequest
	if _, err := decode(data, []string{"csr"}, &v); err != nil {
		return v, err
	}
	if v.CSR == "" || len(v.CSR) > 8192 {
		return v, invalid("renewal CSR out of bounds")
	}
	return v, nil
}

// HostContextRequest is one revision of what an operator says about a
// host. Every field is required; confidentialityYears may be null, for
// unknown.
type HostContextRequest struct {
	Revision             int64  `json:"revision"`
	Sensitivity          string `json:"sensitivity"`
	ConfidentialityYears *int64 `json:"confidentialityYears"`
	Exposure             string `json:"exposure"`
	Criticality          string `json:"criticality"`
}

// DecodeHostContext strictly decodes and validates a host context.
func DecodeHostContext(data []byte) (HostContextRequest, error) {
	var v HostContextRequest
	if _, err := decode(data, []string{"revision", "sensitivity", "confidentialityYears", "exposure", "criticality"}, &v); err != nil {
		return v, err
	}
	if v.Revision < 1 || v.Revision > 100000000 || !optionalRange(v.ConfidentialityYears, 200) ||
		!oneOf(v.Sensitivity, "low", "moderate", "high", "unknown") ||
		!oneOf(v.Exposure, "internet", "internal", "isolated", "unknown") ||
		!oneOf(v.Criticality, "low", "moderate", "high", "unknown") {
		return v, invalid("host context fields out of bounds")
	}
	return v, nil
}
