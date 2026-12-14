// Package assessment ranks what the rules say about one piece of evidence
// into a priority: High, Medium, Low or Unknown. There is no numeric score.
//
// Assess is a pure, deterministic function of the rules' answer, the policy
// and the host's context. It does no I/O, reads no clock, draws no random
// numbers and keeps no state. When the host's context leaves a fact unset,
// the default is used and the assessment says so.
package assessment

import "errors"

// Sensitivity is how sensitive the host's data is.
type Sensitivity string

// Sensitivity values.
const (
	SensitivityLow      Sensitivity = "low"
	SensitivityModerate Sensitivity = "moderate"
	SensitivityHigh     Sensitivity = "high"
	SensitivityUnknown  Sensitivity = "unknown"
)

// Reach is how far the host can be reached from.
type Reach string

// Reach values.
const (
	ReachInternet Reach = "internet"
	ReachInternal Reach = "internal"
	ReachIsolated Reach = "isolated"
	ReachUnknown  Reach = "unknown"
)

// Criticality is how much the business depends on the host.
type Criticality string

// Criticality values.
const (
	CriticalityLow      Criticality = "low"
	CriticalityModerate Criticality = "moderate"
	CriticalityHigh     Criticality = "high"
	CriticalityUnknown  Criticality = "unknown"
)

// MaxConfidentialityYears bounds how long data may be said to need secrecy.
const MaxConfidentialityYears = 200

// The default context, the owner's decision: a host nobody has described
// faces the internet, and its data must stay secret for 2 years. Every
// other fact stays unknown.
const (
	DefaultConfidentialityYears = 2
	DefaultReach                = ReachInternet
)

// Names of the facts an assessment can assume or find missing.
const (
	FactConfidentialityYears = "confidentialityYears"
	FactExposure             = "exposure"
	FactPurpose              = "purpose"
	FactCriticality          = "criticality"
)

// HostContext is what an operator says about a host. An empty value means
// unknown; a nil ConfidentialityYears means unknown.
type HostContext struct {
	Sensitivity          Sensitivity `json:"sensitivity"`
	ConfidentialityYears *int        `json:"confidentialityYears"`
	Exposure             Reach       `json:"exposure"`
	Criticality          Criticality `json:"criticality"`
	// Revision is the context's revision, recorded on each assessment.
	Revision int64 `json:"revision"`
}

// ErrInvalidContext reports a host context with a value outside its
// vocabulary or range. It never echoes the value.
var ErrInvalidContext = errors.New("invalid host context")

// ErrNoPolicy reports a Policy that was not built by a constructor.
var ErrNoPolicy = errors.New("no policy")

// DefaultContext returns the context of a host nobody has described.
func DefaultContext() HostContext {
	years := DefaultConfidentialityYears
	return HostContext{
		Sensitivity:          SensitivityUnknown,
		ConfidentialityYears: &years,
		Exposure:             DefaultReach,
		Criticality:          CriticalityUnknown,
	}
}

// resolved is a context with defaults filled in, and which were filled.
type resolved struct {
	ctx         HostContext
	years       int
	yearsWasSet bool
	reachWasSet bool
}

// resolve checks c and fills the facts it leaves unknown from the default.
func resolve(c HostContext) (resolved, error) {
	if c.Sensitivity == "" {
		c.Sensitivity = SensitivityUnknown
	}
	if c.Exposure == "" {
		c.Exposure = ReachUnknown
	}
	if c.Criticality == "" {
		c.Criticality = CriticalityUnknown
	}
	if !oneOf(c.Sensitivity, SensitivityLow, SensitivityModerate, SensitivityHigh, SensitivityUnknown) ||
		!oneOf(c.Exposure, ReachInternet, ReachInternal, ReachIsolated, ReachUnknown) ||
		!oneOf(c.Criticality, CriticalityLow, CriticalityModerate, CriticalityHigh, CriticalityUnknown) ||
		c.Revision < 0 ||
		(c.ConfidentialityYears != nil && (*c.ConfidentialityYears < 0 || *c.ConfidentialityYears > MaxConfidentialityYears)) {
		return resolved{}, ErrInvalidContext
	}
	r := resolved{ctx: c, years: DefaultConfidentialityYears}
	if c.ConfidentialityYears != nil {
		r.years, r.yearsWasSet = *c.ConfidentialityYears, true
	}
	years := r.years
	r.ctx.ConfidentialityYears = &years
	if c.Exposure != ReachUnknown {
		r.reachWasSet = true
	} else {
		r.ctx.Exposure = DefaultReach
	}
	return r, nil
}

func oneOf[T comparable](v T, allowed ...T) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// Validate reports whether c is within its vocabulary and ranges. An empty
// value is valid and means unknown.
func (c HostContext) Validate() error {
	_, err := resolve(c)
	return err
}
