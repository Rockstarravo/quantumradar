package contracts

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const oldHeartbeat = `{"version":"1","capabilities":["x509:1"],"spoolBytes":0,"lastScanId":null}`

// withBacklog is a heartbeat carrying the item 17 fields as given.
func withBacklog(fields string) []byte {
	return []byte(strings.TrimSuffix(oldHeartbeat, "}") + "," + fields + "}")
}

func TestHeartbeatBacklogIsOptional(t *testing.T) {
	hb, _, err := DecodeHeartbeat([]byte(oldHeartbeat))
	if err != nil || hb.ScansWaiting != nil || hb.OldestWaitingAt != nil || hb.ScansDropped != nil || hb.LastError != nil {
		t.Fatalf("old form: %+v %v", hb, err)
	}
	hb, _, err = DecodeHeartbeat(withBacklog(`"scansWaiting":3,"oldestWaitingAt":"2026-12-10T08:00:00Z",` +
		`"scansDropped":{"count":2,"reasons":["expired","refused"]},"lastError":"unavailable"`))
	if err != nil || *hb.ScansWaiting != 3 || *hb.OldestWaitingAt != "2026-12-10T08:00:00Z" ||
		hb.ScansDropped.Count != 2 || !slices.Equal(hb.ScansDropped.Reasons, []string{"expired", "refused"}) || *hb.LastError != "unavailable" {
		t.Fatalf("new form: %+v %v", hb, err)
	}
	// Explicit nulls read as absent.
	hb, _, err = DecodeHeartbeat(withBacklog(`"scansWaiting":0,"oldestWaitingAt":null,"scansDropped":null,"lastError":null`))
	if err != nil || *hb.ScansWaiting != 0 || hb.OldestWaitingAt != nil || hb.ScansDropped != nil || hb.LastError != nil {
		t.Fatalf("nulls: %+v %v", hb, err)
	}
}

func TestHeartbeatBacklogBounds(t *testing.T) {
	twenty := `"` + strings.Repeat(`expired","`, 19) + `damaged"`
	accepted := []string{
		`"scansWaiting":1000000`,
		`"scansDropped":{"count":1000000,"reasons":[]}`,
		`"scansDropped":{"count":20,"reasons":[` + twenty + `]}`,
		`"scansDropped":{"count":0,"reasons":[]}`,
		`"scansWaiting":1,"oldestWaitingAt":"2026-12-10T08:00:00.123456789+05:30"`,
	}
	for _, code := range HeartbeatErrors {
		accepted = append(accepted, `"lastError":"`+code+`"`)
	}
	for _, f := range accepted {
		if _, _, err := DecodeHeartbeat(withBacklog(f)); err != nil {
			t.Errorf("refused %s: %v", f, err)
		}
	}
	refused := []string{
		`"scansWaiting":-1`,
		`"scansWaiting":1000001`,
		`"scansWaiting":1.5`,
		`"oldestWaitingAt":"2026-12-10T08:00:00Z"`,                  // no scan for the time
		`"scansWaiting":0,"oldestWaitingAt":"2026-12-10T08:00:00Z"`, // none waiting
		`"scansWaiting":1,"oldestWaitingAt":"yesterday"`,            // not a time
		`"scansWaiting":1,"oldestWaitingAt":"` + strings.Repeat("9", 41) + `"`,
		`"scansDropped":{"count":-1,"reasons":[]}`,
		`"scansDropped":{"count":1000001,"reasons":[]}`,
		`"scansDropped":{"count":1}`, // reasons missing
		`"scansDropped":{"count":1,"reasons":null}`,
		`"scansDropped":{"count":1,"reasons":["expired","expired"]}`, // more reasons than scans
		`"scansDropped":{"count":21,"reasons":[` + twenty + `,"expired"]}`,
		`"scansDropped":{"count":1,"reasons":["/var/lib/secret"]}`,
		`"scansDropped":{"count":1,"reasons":["EXPIRED"]}`,
		`"scansDropped":{"count":1,"reasons":["expired"],"paths":[]}`,
		`"scansDropped":3`,
		`"lastError":"server said: no"`,
		`"lastError":""`,
		`"lastError":7`,
		`"stuck":true`,
	}
	for _, f := range refused {
		if _, _, err := DecodeHeartbeat(withBacklog(f)); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %s: %v", f, err)
		}
	}
}

// The collector's encoding of a heartbeat is what the server decodes.
func TestHeartbeatRoundTrip(t *testing.T) {
	waiting, oldest, code := int64(3), "2026-12-10T08:00:00Z", "spool_full"
	in := Heartbeat{Version: "1.2.3", Capabilities: []string{}, SpoolBytes: 10, ScansWaiting: &waiting, OldestWaitingAt: &oldest,
		ScansDropped: &DroppedScans{Count: 4, Reasons: []string{"damaged"}}, LastError: &code}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := DecodeHeartbeat(data)
	if err != nil || *out.ScansWaiting != 3 || *out.OldestWaitingAt != oldest || out.ScansDropped.Count != 4 || *out.LastError != code {
		t.Fatalf("%s: %+v %v", data, out, err)
	}
	// The older form leaves the new fields out entirely.
	data, _ = json.Marshal(Heartbeat{Version: "1", Capabilities: []string{}})
	if strings.Contains(string(data), "scans") || strings.Contains(string(data), "lastError") {
		t.Fatalf("old form carries new fields: %s", data)
	}
}

// FuzzHeartbeat holds every accepted heartbeat to the contract's bounds:
// counts in range, only fixed codes, and a time only with a waiting scan.
func FuzzHeartbeat(f *testing.F) {
	f.Add([]byte(oldHeartbeat))
	f.Add(withBacklog(`"scansWaiting":3,"oldestWaitingAt":"2026-12-10T08:00:00Z","scansDropped":{"count":2,"reasons":["expired","refused"]},"lastError":"unavailable"`))
	f.Add(withBacklog(`"scansWaiting":0,"oldestWaitingAt":null,"scansDropped":null,"lastError":null`))
	f.Add(withBacklog(`"scansDropped":{"count":1,"reasons":["expired","expired"]}`))
	f.Add(withBacklog(`"lastError":"/etc/shadow"`))
	f.Fuzz(func(t *testing.T, data []byte) {
		hb, _, err := DecodeHeartbeat(data)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("refusal is not ErrInvalid: %v", err)
			}
			return
		}
		if w := hb.ScansWaiting; w != nil && (*w < 0 || *w > MaxScansWaiting) {
			t.Fatalf("waiting %d accepted", *w)
		}
		if hb.OldestWaitingAt != nil {
			if _, ok := validTime(*hb.OldestWaitingAt); !ok || hb.ScansWaiting == nil || *hb.ScansWaiting < 1 {
				t.Fatalf("oldest %q accepted with %v waiting", *hb.OldestWaitingAt, hb.ScansWaiting)
			}
		}
		if dr := hb.ScansDropped; dr != nil {
			if dr.Count < 0 || dr.Count > MaxScansDropped || len(dr.Reasons) > MaxDroppedListed || int64(len(dr.Reasons)) > dr.Count {
				t.Fatalf("dropped %+v accepted", dr)
			}
			for _, r := range dr.Reasons {
				if !slices.Contains(DropReasons, r) {
					t.Fatalf("reason %q accepted", r)
				}
			}
		}
		if hb.LastError != nil && !slices.Contains(HeartbeatErrors, *hb.LastError) {
			t.Fatalf("error %q accepted", *hb.LastError)
		}
	})
}
