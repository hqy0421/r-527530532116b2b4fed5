package filters

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"groupferry/control"
	"groupferry/listeners"
)

func testMember(receiver string, generation uint64) listeners.Member {
	return listeners.Member{
		Key:        listeners.Key{Interface: "lab0", Group: netip.MustParseAddr("239.2.2.2"), Receiver: receiver},
		Generation: generation,
	}
}

func ruleWithEvidence(receiver string, mode Mode, sources []netip.Addr, sequence uint64, index uint16, recordType control.RecordType) Rule {
	return Rule{
		Key:              testMember(receiver, 1).Key,
		MemberGeneration: 1,
		QueryGeneration:  1,
		Sequence:         sequence,
		Mode:             mode,
		Sources:          sources,
		ChangedAt:        time.Unix(100, 0).UTC(),
		Evidence: Evidence{
			Provenance:  ProvenanceControl,
			Sequence:    sequence,
			RecordIndex: index,
			RecordType:  recordType,
		},
	}
}

func TestSaveLoadV2PreservesControlCoordinatesAndEvidence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filters.json")
	now := time.Unix(100, 0).UTC()
	source := netip.MustParseAddr("192.0.2.1")
	engine := NewEngine()
	rule := ruleWithEvidence("r1", ModeInclude, []netip.Addr{source}, 42, 3, control.RecordAllowSources)
	if _, err := engine.Set(testMember("r1", 1), rule); err != nil {
		t.Fatal(err)
	}
	if err := engine.Save(path, now); err != nil {
		t.Fatal(err)
	}
	restored := NewEngine()
	warnings, err := restored.Load(path, []listeners.Member{testMember("r1", 1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	got, ok := restored.Rule(rule.Key)
	if !ok {
		t.Fatal("rule missing after reload")
	}
	if got.Evidence.Provenance != ProvenanceControl || got.Evidence.Sequence != 42 ||
		got.Evidence.RecordIndex != 3 || got.Evidence.RecordType != control.RecordAllowSources {
		t.Fatalf("evidence not preserved: %#v", got.Evidence)
	}
	verdict := restored.Verdict(testMember("r1", 1), source)
	if !verdict.Eligible || verdict.Reason != ReasonIncludedSource || verdict.Provenance != ProvenanceControl ||
		verdict.RecordIndex != 3 || verdict.RecordType != control.RecordAllowSources {
		t.Fatalf("verdict lost evidence: %#v", verdict)
	}
}

// TestLoadV1SnapshotKeepsForwardingButMarksMigration locks the core migration
// contract: old snapshots have no evidence, yet the stored INCLUDE/EXCLUDE
// result still forwards identically, with the explanation marked as migration.
func TestLoadV1SnapshotKeepsForwardingButMarksMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filters-v1.json")
	legacy := `{
  "format": 1,
  "saved_at": "2026-11-30T11:59:45Z",
  "rules": [
    {"interface":"lab0","group":"239.2.2.2","receiver":"inc","member_generation":1,"query_generation":1,"sequence":7,"mode":"include","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:40Z"},
    {"interface":"lab0","group":"239.2.2.2","receiver":"exc","member_generation":1,"query_generation":1,"sequence":8,"mode":"exclude","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:41Z"}
  ]
}
`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine()
	warnings, err := engine.Load(path, []listeners.Member{testMember("inc", 1), testMember("exc", 1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("migration should not warn on matching members: %v", warnings)
	}
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	includeVerdict := engine.Verdict(testMember("inc", 1), a)
	if !includeVerdict.Eligible || includeVerdict.Reason != ReasonMigratedIncludeMatched || includeVerdict.Provenance != ProvenanceMigrated {
		t.Fatalf("include matched: %#v", includeVerdict)
	}
	if v := engine.Verdict(testMember("inc", 1), b); v.Eligible || v.Reason != ReasonMigratedIncludeMissed {
		t.Fatalf("include missed: %#v", v)
	}
	excludeVerdict := engine.Verdict(testMember("exc", 1), a)
	if excludeVerdict.Eligible || excludeVerdict.Reason != ReasonMigratedExcludeMatched {
		t.Fatalf("exclude matched: %#v", excludeVerdict)
	}
	if v := engine.Verdict(testMember("exc", 1), b); !v.Eligible || v.Reason != ReasonMigratedExcludeMissed {
		t.Fatalf("exclude missed: %#v", v)
	}
	// A re-save upgrades the migrated rules to format 2 with explicit evidence.
	if err := engine.Save(filepath.Join(t.TempDir(), "next.json"), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestMigratedRuleBackfilledByControlRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filters-v1.json")
	legacy := `{
  "format": 1,
  "saved_at": "2026-11-30T11:59:45Z",
  "rules": [
    {"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":7,"mode":"include","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:40Z"}
  ]
}
`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine()
	if _, err := engine.Load(path, []listeners.Member{testMember("r1", 1)}); err != nil {
		t.Fatal(err)
	}
	header := control.Header{Version: control.Version2, Interface: "lab0", Receiver: "r1", Sequence: 9, Generation: 1}
	record := control.Record{Type: control.RecordBlockSources, Group: netip.MustParseAddr("239.2.2.2"), Sources: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	member := testMember("r1", 1)
	current, _ := engine.Rule(member.Key)
	rule, err := ApplyRecord(member, &current, header, record, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rule.Evidence.Provenance != ProvenanceControl || rule.Evidence.Sequence != 9 || rule.Evidence.RecordIndex != 2 {
		t.Fatalf("backfilled evidence wrong: %#v", rule.Evidence)
	}
	if _, err := engine.Set(member, *rule); err != nil {
		t.Fatal(err)
	}
	v := engine.Verdict(member, netip.MustParseAddr("192.0.2.9"))
	if v.Provenance != ProvenanceControl || v.Reason == ReasonMigratedExcludeMissed {
		t.Fatalf("migration provenance survived backfill: %#v", v)
	}
}

// TestLoadDropsRulesWhenMemberGenerationRolledOver covers both v1 backfill and
// v2 restore: a member that has changed generations never inherits an old rule.
func TestLoadDropsRulesWhenMemberGenerationRolledOver(t *testing.T) {
	cases := []struct {
		name   string
		format int
		body   string
	}{
		{
			name:   "v1-migrated",
			format: 1,
			body:   `{"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":7,"mode":"include","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:40Z"}`,
		},
		{
			name:   "v2-evidenced",
			format: 2,
			body:   `{"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":7,"mode":"include","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"control","sequence":7,"record_index":0,"record_type":3}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "filters.json")
			snapshot := `{"format":` + strconv.Itoa(tc.format) + `,"saved_at":"2026-11-30T11:59:45Z","rules":[` + tc.body + `]}`
			if err := os.WriteFile(path, []byte(snapshot), 0o600); err != nil {
				t.Fatal(err)
			}
			engine := NewEngine()
			warnings, err := engine.Load(path, []listeners.Member{testMember("r1", 2)})
			if err != nil {
				t.Fatal(err)
			}
			if len(warnings) != 1 || warnings[0] != "dropped generation-mismatched filter lab0/239.2.2.2/r1" {
				t.Fatalf("warnings=%v", warnings)
			}
			if _, ok := engine.Rule(testMember("r1", 2).Key); ok {
				t.Fatal("old rule inherited by new member generation")
			}
			// Without a rule the new member stays any-source, which is the
			// engine default rather than a migrated verdict.
			v := engine.Verdict(testMember("r1", 2), netip.MustParseAddr("192.0.2.9"))
			if !v.Eligible || v.Reason != ReasonAnySourceMember {
				t.Fatalf("unexpected verdict: %#v", v)
			}
		})
	}
}

// TestLoadUnknownEvidenceTypeAbortsAndKeepsOldSnapshot enforces the mixed
// version rule: evidence pointing at a control record type this build does not
// understand can never default to any-source. The load fails and the engine
// keeps its complete in-memory snapshot untouched.
func TestLoadUnknownEvidenceTypeAbortsAndKeepsOldSnapshot(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.json")
	engine := NewEngine()
	source := netip.MustParseAddr("192.0.2.1")
	if _, err := engine.Set(testMember("r1", 1), ruleWithEvidence("r1", ModeInclude, []netip.Addr{source}, 1, 0, control.RecordInclude)); err != nil {
		t.Fatal(err)
	}
	if err := engine.Save(goodPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Load(goodPath, []listeners.Member{testMember("r1", 1)}); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(dir, "bad.json")
	withUnknownType := `{
  "format": 2,
  "saved_at": "2026-11-30T11:59:45Z",
  "rules": [
    {"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":5,"mode":"exclude","sources":[],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"control","sequence":5,"record_index":0,"record_type":99}}
  ]
}
`
	if err := os.WriteFile(badPath, []byte(withUnknownType), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Load(badPath, []listeners.Member{testMember("r1", 1)}); err == nil {
		t.Fatal("unknown evidence record type was accepted")
	}
	rule, ok := engine.Rule(testMember("r1", 1).Key)
	if !ok {
		t.Fatal("failed upgrade destroyed the previous snapshot")
	}
	if rule.Mode != ModeInclude || rule.Evidence.RecordType != control.RecordInclude {
		t.Fatalf("engine state mutated after failed upgrade: %#v", rule)
	}
	v := engine.Verdict(testMember("r1", 1), source)
	if !v.Eligible || v.Reason != ReasonIncludedSource {
		t.Fatalf("failed upgrade changed forwarding: %#v", v)
	}
}

func TestLoadMalformedSnapshotAbortsWithoutPartialRules(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.json")
	engine := NewEngine()
	if _, err := engine.Set(testMember("r1", 1), ruleWithEvidence("r1", ModeExclude, nil, 1, 0, control.RecordJoin)); err != nil {
		t.Fatal(err)
	}
	if err := engine.Save(goodPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Load(goodPath, []listeners.Member{testMember("r1", 1)}); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	cases := map[string]string{
		"unknown-format":    `{"format":9,"saved_at":"2026-11-30T11:59:45Z","rules":[]}`,
		"bad-provenance":    `{"format":2,"saved_at":"2026-11-30T11:59:45Z","rules":[{"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":5,"mode":"exclude","sources":[],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"bogus","sequence":5,"record_index":0,"record_type":1}}]}`,
		"sequence-mismatch": `{"format":2,"saved_at":"2026-11-30T11:59:45Z","rules":[{"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":5,"mode":"exclude","sources":[],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"control","sequence":6,"record_index":0,"record_type":1}}]}`,
		"unknown-field":     `{"format":2,"saved_at":"2026-11-30T11:59:45Z","rules":[],"surprise":true}`,
		"invalid-mode":      `{"format":2,"saved_at":"2026-11-30T11:59:45Z","rules":[{"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":5,"mode":"maybe","sources":[],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"control","sequence":5,"record_index":0,"record_type":1}}]}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(bad, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.Load(bad, []listeners.Member{testMember("r1", 1)}); err == nil {
				t.Fatalf("%s snapshot accepted", name)
			}
			if _, ok := engine.Rule(testMember("r1", 1).Key); !ok {
				t.Fatalf("%s upgrade left the engine without its previous snapshot", name)
			}
		})
	}
}

func TestV1ResaveRoundTripsAsV2WithMigratedProvenance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filters-v1.json")
	legacy := `{
  "format": 1,
  "saved_at": "2026-11-30T11:59:45Z",
  "rules": [
    {"interface":"lab0","group":"239.2.2.2","receiver":"r1","member_generation":1,"query_generation":1,"sequence":7,"mode":"include","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:40Z"}
  ]
}
`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine()
	if _, err := engine.Load(path, []listeners.Member{testMember("r1", 1)}); err != nil {
		t.Fatal(err)
	}
	upgradedPath := filepath.Join(t.TempDir(), "filters-v2.json")
	if err := engine.Save(upgradedPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	reloaded := NewEngine()
	if _, err := reloaded.Load(upgradedPath, []listeners.Member{testMember("r1", 1)}); err != nil {
		t.Fatal(err)
	}
	rule, ok := reloaded.Rule(testMember("r1", 1).Key)
	if !ok {
		t.Fatal("rule missing after v1->v2 round trip")
	}
	if rule.Evidence.Provenance != ProvenanceMigrated || rule.Evidence.Sequence != 7 {
		t.Fatalf("upgraded evidence wrong: %#v", rule.Evidence)
	}
}

func TestLoadDropsOrphanAndMismatchedRulesWithWarnings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filters.json")
	snapshot := `{
  "format": 2,
  "saved_at": "2026-11-30T11:59:45Z",
  "rules": [
    {"interface":"lab0","group":"239.2.2.2","receiver":"present","member_generation":1,"query_generation":1,"sequence":1,"mode":"exclude","sources":[],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"control","sequence":1,"record_index":0,"record_type":1}},
    {"interface":"lab0","group":"239.2.2.2","receiver":"gone","member_generation":1,"query_generation":1,"sequence":2,"mode":"exclude","sources":[],"changed_at":"2026-11-30T11:59:40Z","evidence":{"provenance":"control","sequence":2,"record_index":0,"record_type":1}}
  ]
}
`
	if err := os.WriteFile(path, []byte(snapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine()
	warnings, err := engine.Load(path, []listeners.Member{testMember("present", 1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || warnings[0] != "dropped orphan filter lab0/239.2.2.2/gone" {
		t.Fatalf("warnings=%v", warnings)
	}
	if _, ok := engine.Rule(testMember("present", 1).Key); !ok {
		t.Fatal("matching rule was dropped")
	}
	if _, ok := engine.Rule(testMember("gone", 1).Key); ok {
		t.Fatal("orphan rule was restored")
	}
}

// TestLoadLegacyExampleMigratesAllRules exercises the checked-in pre-evidence
// snapshot: every rule keeps its stored INCLUDE/EXCLUDE eligibility and is
// explained as migration-sourced, and a generation rollover discards the rule.
func TestLoadLegacyExampleMigratesAllRules(t *testing.T) {
	path := filepath.Join("..", "examples", "v1-filters.json")
	members := []listeners.Member{
		{Key: listeners.Key{Interface: "lab0", Group: netip.MustParseAddr("239.35.0.1"), Receiver: "alpha"}, Generation: 1},
		{Key: listeners.Key{Interface: "lab0", Group: netip.MustParseAddr("239.35.0.1"), Receiver: "beta"}, Generation: 1},
		{Key: listeners.Key{Interface: "lab1", Group: netip.MustParseAddr("ff3e::35"), Receiver: "gamma"}, Generation: 7},
	}
	engine := NewEngine()
	if _, err := engine.Load(path, members); err != nil {
		t.Fatal(err)
	}
	alpha, ok := engine.Rule(members[0].Key)
	if !ok {
		t.Fatal("alpha rule missing")
	}
	if alpha.Mode != ModeInclude || alpha.Evidence.Provenance != ProvenanceMigrated ||
		alpha.Evidence.RecordType != 0 || alpha.Evidence.Sequence != 41 {
		t.Fatalf("alpha migration wrong: %#v", alpha.Evidence)
	}
	source := netip.MustParseAddr("192.0.2.10")
	blocked := netip.MustParseAddr("192.0.2.11")
	if v := engine.Verdict(members[0], source); !v.Eligible || v.Reason != ReasonMigratedIncludeMatched {
		t.Fatalf("alpha verdict: %#v", v)
	}
	if v := engine.Verdict(members[1], blocked); v.Eligible || v.Reason != ReasonMigratedExcludeMatched {
		t.Fatalf("beta verdict: %#v", v)
	}
	if v := engine.Verdict(members[1], source); !v.Eligible || v.Reason != ReasonMigratedExcludeMissed {
		t.Fatalf("beta non-blocked verdict: %#v", v)
	}
	// gamma is an empty exclude set, so every source is eligible.
	if v := engine.Verdict(members[2], netip.MustParseAddr("192.0.2.99")); !v.Eligible ||
		v.Reason != ReasonMigratedExcludeMissed {
		t.Fatalf("gamma verdict: %#v", v)
	}
	// Reloading against a rolled-over member generation discards every rule.
	rolled := []listeners.Member{
		{Key: members[0].Key, Generation: 2},
		{Key: members[1].Key, Generation: 2},
		{Key: members[2].Key, Generation: 8},
	}
	warnings, err := NewEngine().Load(path, rolled)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 3 {
		t.Fatalf("expected 3 generation-mismatch warnings, got %v", warnings)
	}
}
