package groupferry

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"groupferry/filters"
	"groupferry/forward"
	"groupferry/listeners"
	"groupferry/queries"
)

// TestMigratedSnapshotReasonsFlowIntoForwardReceipts verifies the end-to-end
// migration contract: a pre-evidence v1 filter snapshot keeps forwarding under
// its stored INCLUDE/EXCLUDE result, while every receipt and reconciliation
// explanation names the migrated provenance instead of a fabricated record.
func TestMigratedSnapshotReasonsFlowIntoForwardReceipts(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	clock := queries.NewManualClock(now)
	sink := forward.NewMemorySink()
	service, err := New(ServiceConfig{Clock: clock, Query: queries.DefaultConfig(), Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	group := netip.MustParseAddr("239.35.0.1")
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	// Authoritative members come back through their own snapshot path at the
	// same generation as the persisted filter rules.
	members := []listeners.Member{
		{Key: listeners.Key{Interface: "lab0", Group: group, Receiver: "inc"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
		{Key: listeners.Key{Interface: "lab0", Group: group, Receiver: "exc"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
	}
	if err := service.Listeners.Replace(members, 1, now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "filters-v1.json")
	legacy := `{
  "format": 1,
  "saved_at": "2026-11-30T11:59:45Z",
  "rules": [
    {"interface":"lab0","group":"239.35.0.1","receiver":"inc","member_generation":1,"query_generation":1,"sequence":7,"mode":"include","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:40Z"},
    {"interface":"lab0","group":"239.35.0.1","receiver":"exc","member_generation":1,"query_generation":1,"sequence":8,"mode":"exclude","sources":["192.0.2.1"],"changed_at":"2026-11-30T11:59:41Z"}
  ]
}
`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	warnings, err := service.Filters.Load(path, members)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	// Source a: include member is eligible (matched include), exclude member is
	// not (matched exclude). Forwarding results must match the old semantics.
	planA, err := service.PublishPlan("lab0", group, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(planA.Recipients) != 1 || planA.Recipients[0].Key.Receiver != "inc" {
		t.Fatalf("plan a recipients=%v", planA.Recipients)
	}
	if planA.Recipients[0].Verdict.Reason != filters.ReasonMigratedIncludeMatched ||
		planA.Recipients[0].Verdict.Provenance != filters.ProvenanceMigrated {
		t.Fatalf("include receipt lost migration marking: %#v", planA.Recipients[0].Verdict)
	}
	resultA, _, err := service.Send(forward.Datagram{ID: "d-a", Interface: "lab0", Group: group, Source: a, Payload: []byte("x"), ReceivedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if len(resultA.Receipts) != 1 || resultA.Receipts[0].RuleReason != filters.ReasonMigratedIncludeMatched {
		t.Fatalf("forward receipt reason=%v", resultA.Receipts)
	}
	// Source b: include member is filtered out, exclude member is eligible.
	planB, err := service.PublishPlan("lab0", group, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(planB.Recipients) != 1 || planB.Recipients[0].Key.Receiver != "exc" {
		t.Fatalf("plan b recipients=%v", planB.Recipients)
	}
	if planB.Recipients[0].Verdict.Reason != filters.ReasonMigratedExcludeMissed {
		t.Fatalf("exclude receipt reason=%q", planB.Recipients[0].Verdict.Reason)
	}
}
