package inventory

import (
	"strings"
	"testing"
	"time"
)

// FuzzDecodeCursor checks the findings cursor, which comes back from the
// browser: any cursor it accepts encodes back to exactly the same text, so
// no two cursors name one position and nothing extra rides along.
func FuzzDecodeCursor(f *testing.F) {
	at := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	p := findingPosition{
		assetID:     "11111111-1111-4111-8111-111111111111",
		scopeID:     "22222222-2222-4222-8222-222222222222",
		fingerprint: []byte(strings.Repeat("f", 32)),
		name:        "Web server 1",
		at:          at,
	}
	for sort := range sortCodes {
		f.Add(sort, encodeCursor(sort, p))
	}
	// The last priority position: a finding not ranked yet, with no key size.
	last := p
	last.positions, last.keyBits = maxPositions, unknownKeyBits
	f.Add(SortPriority, encodeCursor(SortPriority, last))
	f.Add(SortAsset, "")
	f.Add(SortRecent, "AAAA")
	f.Fuzz(func(t *testing.T, sort, c string) {
		if _, known := sortCodes[sort]; !known {
			return
		}
		got, err := decodeCursor(sort, c)
		if err != nil {
			return
		}
		if again := encodeCursor(sort, got); again != c {
			t.Fatalf("cursor %q for %s decodes to %+v, which encodes as %q", c, sort, got, again)
		}
	})
}
