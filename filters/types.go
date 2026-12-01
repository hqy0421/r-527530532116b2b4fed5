package filters

import (
	"net/netip"
	"sort"
	"time"

	"groupferry/control"
	"groupferry/listeners"
)

type Mode string

const (
	ModeInclude Mode = "include"
	ModeExclude Mode = "exclude"
)

// Provenance records where a rule (and the verdict derived from it) originated.
// Live rules are backed by a control record; rules migrated from a pre-evidence
// snapshot keep forwarding under their stored INCLUDE/EXCLUDE result but must
// explain themselves as migration-sourced until a same-generation control
// record replaces them.
type Provenance string

const (
	ProvenanceControl  Provenance = "control"
	ProvenanceMigrated Provenance = "migrated"
)

// Verdict reason strings. The migrated variants preserve the exact
// INCLUDE/EXCLUDE eligibility of the old snapshot while making the weaker
// evidence explicit in every explanation, receipt and reconciliation report.
const (
	ReasonAnySourceMember        = "any-source-member"
	ReasonIncludedSource         = "included-source"
	ReasonSourceNotInIncludeSet  = "source-not-in-include-set"
	ReasonExcludedSource         = "excluded-source"
	ReasonSourceNotInExcludeSet  = "source-not-in-exclude-set"
	ReasonMigratedIncludeMatched = "migrated-include-source"
	ReasonMigratedIncludeMissed  = "migrated-source-not-in-include-set"
	ReasonMigratedExcludeMatched = "migrated-excluded-source"
	ReasonMigratedExcludeMissed  = "migrated-source-not-in-exclude-set"
	ReasonMemberExpired          = "member-expired"
)

// Evidence binds a rule to the original control record that last decided it.
// Sequence is the frame header sequence and RecordIndex is the record's
// position inside that frame, so the exact control record stays identifiable
// across snapshot upgrades.
type Evidence struct {
	Provenance  Provenance         `json:"provenance"`
	Sequence    uint64             `json:"sequence"`
	RecordIndex uint16             `json:"record_index"`
	RecordType  control.RecordType `json:"record_type"`
}

type Rule struct {
	Key              listeners.Key
	MemberGeneration uint64
	QueryGeneration  uint64
	Sequence         uint64
	Mode             Mode
	Sources          []netip.Addr
	ChangedAt        time.Time
	Evidence         Evidence
}

type Verdict struct {
	Eligible         bool
	Reason           string
	Provenance       Provenance
	RuleMode         Mode
	MatchedSource    bool
	MemberGeneration uint64
	QueryGeneration  uint64
	Sequence         uint64
	RecordIndex      uint16
	RecordType       control.RecordType
}

type Recipient struct {
	Key     listeners.Key
	Verdict Verdict
}

type PlanKey struct {
	Interface string
	Group     netip.Addr
	Source    netip.Addr
}

type Plan struct {
	Generation uint64
	BuiltAt    time.Time
	Key        PlanKey
	Recipients []Recipient
}

func CloneRule(rule Rule) Rule {
	out := rule
	out.Sources = append([]netip.Addr(nil), rule.Sources...)
	return out
}

func ClonePlan(plan Plan) Plan {
	out := plan
	out.Recipients = append([]Recipient(nil), plan.Recipients...)
	return out
}

func normalizeSources(sources []netip.Addr) []netip.Addr {
	result := make([]netip.Addr, 0, len(sources))
	seen := make(map[netip.Addr]struct{}, len(sources))
	for _, source := range sources {
		source = source.Unmap()
		if _, ok := seen[source]; ok {
			continue
		}
		seen[source] = struct{}{}
		result = append(result, source)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Compare(result[j]) < 0 })
	return result
}
