package filters

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"groupferry/control"
	"groupferry/listeners"
)

const (
	snapshotFormatV1 = 1
	snapshotFormatV2 = 2
)

type persistedEvidence struct {
	Provenance  Provenance         `json:"provenance"`
	Sequence    uint64             `json:"sequence"`
	RecordIndex uint16             `json:"record_index"`
	RecordType  control.RecordType `json:"record_type"`
}

type persistedRule struct {
	Interface        string            `json:"interface"`
	Group            string            `json:"group"`
	Receiver         string            `json:"receiver"`
	MemberGeneration uint64            `json:"member_generation"`
	QueryGeneration  uint64            `json:"query_generation"`
	Sequence         uint64            `json:"sequence"`
	Mode             Mode              `json:"mode"`
	Sources          []string          `json:"sources"`
	ChangedAt        time.Time         `json:"changed_at"`
	Evidence         persistedEvidence `json:"evidence"`
}

type ruleSnapshot struct {
	Format  int             `json:"format"`
	SavedAt time.Time       `json:"saved_at"`
	Rules   []persistedRule `json:"rules"`
}

func (e *Engine) Save(path string, now time.Time) error {
	if path == "" {
		return errors.New("filter snapshot path is required")
	}
	snapshot := ruleSnapshot{Format: snapshotFormatV2, SavedAt: now.UTC()}
	for _, rule := range e.Rules() {
		item := persistedRule{
			Interface: rule.Key.Interface, Group: rule.Key.Group.String(), Receiver: rule.Key.Receiver,
			MemberGeneration: rule.MemberGeneration, QueryGeneration: rule.QueryGeneration,
			Sequence: rule.Sequence, Mode: rule.Mode, ChangedAt: rule.ChangedAt,
			Evidence: persistedEvidence{
				Provenance:  rule.Evidence.Provenance,
				Sequence:    rule.Evidence.Sequence,
				RecordIndex: rule.Evidence.RecordIndex,
				RecordType:  rule.Evidence.RecordType,
			},
		}
		// Rules created outside the control path (or migrated from a v1
		// snapshot that has not been re-saved yet) still get a complete v2
		// record; the migrated provenance keeps the weaker evidence explicit.
		if item.Evidence.Provenance == "" {
			item.Evidence.Provenance = ProvenanceMigrated
			item.Evidence.Sequence = rule.Sequence
		}
		for _, source := range rule.Sources {
			item.Sources = append(item.Sources, source.String())
		}
		snapshot.Rules = append(snapshot.Rules, item)
	}
	encoded, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err = os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".filters-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err = temp.Write(encoded); err != nil {
		temp.Close()
		return err
	}
	if err = temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Load restores rules from a versioned snapshot. The whole upgrade is staged
// before touching engine state: any malformed record, unknown evidence type or
// unsupported format aborts with an error and leaves the engine holding the
// complete previous snapshot instead of a partially migrated one.
func (e *Engine) Load(path string, members []listeners.Member) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var snapshot ruleSnapshot
	if err = decoder.Decode(&snapshot); err != nil {
		return nil, fmt.Errorf("decode filter snapshot: %w", err)
	}
	if err = ensureEOF(decoder); err != nil {
		return nil, err
	}
	if snapshot.Format != snapshotFormatV1 && snapshot.Format != snapshotFormatV2 {
		return nil, fmt.Errorf("unsupported filter snapshot %d", snapshot.Format)
	}
	memberByKey := make(map[listeners.Key]listeners.Member, len(members))
	for _, member := range members {
		memberByKey[member.Key] = member
	}
	warnings := make([]string, 0)
	next := make(map[listeners.Key]Rule)
	for index, item := range snapshot.Rules {
		group, err := netip.ParseAddr(item.Group)
		if err != nil || !group.IsMulticast() {
			return nil, fmt.Errorf("rule %d has invalid group", index)
		}
		key := listeners.Key{Interface: item.Interface, Group: group.Unmap(), Receiver: item.Receiver}
		sources := make([]netip.Addr, 0, len(item.Sources))
		for _, text := range item.Sources {
			source, err := netip.ParseAddr(text)
			if err != nil || source.IsMulticast() {
				return nil, fmt.Errorf("rule %d has invalid source", index)
			}
			sources = append(sources, source.Unmap())
		}
		if item.Mode != ModeInclude && item.Mode != ModeExclude {
			return nil, fmt.Errorf("rule %d has unknown mode %q", index, item.Mode)
		}
		evidence, err := restoreEvidence(snapshot.Format, item)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", index, err)
		}
		member, exists := memberByKey[key]
		if !exists {
			warnings = append(warnings, "dropped orphan filter "+key.String())
			continue
		}
		if item.MemberGeneration != member.Generation {
			// The member has rolled generations since the rule was persisted.
			// A migrated rule cannot be backfilled onto the new member and a
			// v2 rule's evidence no longer decides the current member, so the
			// old rule is discarded rather than inherited.
			warnings = append(warnings, "dropped generation-mismatched filter "+key.String())
			continue
		}
		rule := Rule{
			Key: key, MemberGeneration: item.MemberGeneration, QueryGeneration: item.QueryGeneration,
			Sequence: item.Sequence, Mode: item.Mode, Sources: sources,
			ChangedAt: item.ChangedAt, Evidence: evidence,
		}
		next[key] = CloneRule(rule)
	}
	e.mu.Lock()
	e.rules = next
	e.lastPlans = make(map[PlanKey]Plan)
	e.mu.Unlock()
	return warnings, nil
}

// restoreEvidence reconstructs verdict evidence. v1 snapshots predate evidence:
// the rule still forwards under its stored INCLUDE/EXCLUDE result, but the
// explanation is marked as migration-sourced. v2 evidence must reference a
// record type this build understands, otherwise the rule cannot be trusted and
// the whole upgrade fails instead of silently defaulting to any-source.
func restoreEvidence(format int, item persistedRule) (Evidence, error) {
	if format == snapshotFormatV1 {
		return Evidence{Provenance: ProvenanceMigrated, Sequence: item.Sequence}, nil
	}
	switch item.Evidence.Provenance {
	case ProvenanceControl:
		if !control.IsKnownRecordType(uint8(item.Evidence.RecordType)) {
			return Evidence{}, fmt.Errorf("evidence references unknown control record type %d", item.Evidence.RecordType)
		}
	case ProvenanceMigrated:
		// A migrated rule predates evidence and has no original control
		// record; naming one would fabricate provenance the snapshot never had.
		if item.Evidence.RecordType != 0 || item.Evidence.RecordIndex != 0 {
			return Evidence{}, errors.New("migrated evidence cannot name a control record")
		}
	default:
		return Evidence{}, fmt.Errorf("unknown evidence provenance %q", item.Evidence.Provenance)
	}
	if item.Evidence.Sequence != item.Sequence {
		return Evidence{}, errors.New("evidence sequence does not match rule sequence")
	}
	return Evidence{
		Provenance:  item.Evidence.Provenance,
		Sequence:    item.Evidence.Sequence,
		RecordIndex: item.Evidence.RecordIndex,
		RecordType:  item.Evidence.RecordType,
	}, nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("snapshot contains multiple JSON values")
		}
		return err
	}
	return nil
}
