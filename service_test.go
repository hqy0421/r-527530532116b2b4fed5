package groupferry

import (
	"net/netip"
	"testing"
	"time"

	"groupferry/control"
	"groupferry/filters"
	"groupferry/forward"
	"groupferry/listeners"
	"groupferry/queries"
)

func TestSourceSpecificEndToEnd(t *testing.T) {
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
	for _, item := range []struct {
		name   string
		source netip.Addr
	}{{"one", a}, {"two", b}} {
		_, err = service.ApplyControl(control.Message{Header: control.Header{Version: control.Version2, Interface: "lab0", Receiver: item.name, Sequence: 1, Generation: 1, SentAt: now}, Records: []control.Record{{Type: control.RecordInclude, Group: group, Sources: []netip.Addr{item.source}, Lease: time.Minute}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	plan, err := service.PublishPlan("lab0", group, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Recipients) != 1 || plan.Recipients[0].Key.Receiver != "one" {
		t.Fatalf("plan=%#v", plan)
	}
	_, report, err := service.Send(forward.Datagram{ID: "d1", Interface: "lab0", Group: group, Source: a, Payload: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Gaps) != 0 || len(sink.Messages("one")) != 1 || len(sink.Messages("two")) != 0 {
		t.Fatalf("report=%#v", report)
	}
}

func TestMultiRecordValidationIsAtomic(t *testing.T) {
	service, _ := New(ServiceConfig{})
	group := netip.MustParseAddr("239.1.1.1")
	_, err := service.ApplyControl(control.Message{Header: control.Header{Version: control.Version2, Interface: "lab0", Receiver: "r", Sequence: 1, Generation: 1}, Records: []control.Record{{Type: control.RecordJoin, Group: group}, {Type: control.RecordJoin, Group: netip.MustParseAddr("192.0.2.1")}}})
	if err == nil {
		t.Fatal("invalid transaction accepted")
	}
	if len(service.Listeners.Active("", time.Now())) != 0 {
		t.Fatal("partial record applied")
	}
}

func TestRuleEvidenceCarriesOriginalControlCoordinates(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	service, _ := New(ServiceConfig{Clock: queries.NewManualClock(now), Query: queries.DefaultConfig()})
	group := netip.MustParseAddr("239.35.0.1")
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	// Record 0 joins, record 1 installs the source filter. The evidence must
	// point at record 1 of sequence 5, not at the join.
	message := control.Message{
		Header: control.Header{Version: control.Version2, Interface: "lab0", Receiver: "r1", Sequence: 5, Generation: 1, SentAt: now},
		Records: []control.Record{
			{Type: control.RecordJoin, Group: group, Lease: time.Minute},
			{Type: control.RecordInclude, Group: group, Sources: []netip.Addr{a}, Lease: time.Minute},
		},
	}
	if _, err := service.ApplyControl(message); err != nil {
		t.Fatal(err)
	}
	rule, ok := service.Filters.Rule(listeners.Key{Interface: "lab0", Group: group, Receiver: "r1"})
	if !ok {
		t.Fatal("rule missing")
	}
	if rule.Evidence.Provenance != filters.ProvenanceControl || rule.Evidence.Sequence != 5 ||
		rule.Evidence.RecordIndex != 1 || rule.Evidence.RecordType != control.RecordInclude {
		t.Fatalf("evidence does not name the original record: %#v", rule.Evidence)
	}
	plan, err := service.PublishPlan("lab0", group, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Recipients) != 1 {
		t.Fatalf("recipients=%v", plan.Recipients)
	}
	verdict := plan.Recipients[0].Verdict
	if verdict.RecordIndex != 1 || verdict.RecordType != control.RecordInclude ||
		verdict.Provenance != filters.ProvenanceControl || verdict.Reason != filters.ReasonIncludedSource {
		t.Fatalf("plan verdict lost evidence: %#v", verdict)
	}
	// Source b is not in the include set and must stay ineligible.
	planB, err := service.PublishPlan("lab0", group, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(planB.Recipients) != 0 {
		t.Fatalf("unexpected recipient for excluded source: %#v", planB.Recipients)
	}
}

func TestOpaqueRecordDoesNotFabricateEvidence(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	service, _ := New(ServiceConfig{Clock: queries.NewManualClock(now), Query: queries.DefaultConfig()})
	group := netip.MustParseAddr("239.35.0.1")
	message := control.Message{
		Header: control.Header{Version: control.Version2, Interface: "lab0", Receiver: "r1", Sequence: 1, Generation: 1, SentAt: now},
		Records: []control.Record{
			{Type: control.RecordJoin, Group: group, Lease: time.Minute},
			{OpaqueType: 99, Opaque: []byte{1, 2, 3}},
		},
	}
	receipt, err := service.ApplyControl(message)
	if err != nil {
		t.Fatal(err)
	}
	if len(receipt.Warnings) != 1 {
		t.Fatalf("opaque record warning missing: %#v", receipt)
	}
	rule, ok := service.Filters.Rule(listeners.Key{Interface: "lab0", Group: group, Receiver: "r1"})
	if !ok {
		t.Fatal("join did not install a rule")
	}
	if rule.Evidence.RecordType != control.RecordJoin || rule.Evidence.RecordIndex != 0 {
		t.Fatalf("opaque record leaked into evidence: %#v", rule.Evidence)
	}
}
