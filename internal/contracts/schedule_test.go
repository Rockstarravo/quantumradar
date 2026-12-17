package contracts

import "testing"

func TestValidSchedule(t *testing.T) {
	for _, c := range []struct {
		hours, freshness int
		daily            string
		want             bool
	}{
		{0, 168, "", true}, {1, 2, "", true}, {6, 8, "", true}, {12, 15, "", true},
		{24, 30, "", true}, {24, 30, "00:00", true}, {24, 30, "23:59", true},
		{168, 210, "", true}, {168, 168, "", false}, {168, 210, "04:30", false},
		{24, 30, "24:00", false}, {24, 30, "1:00", false}, {6, 8, "12:00", false},
		{24, 24, "", false}, {2, 3, "", false}, {0, 24, "02:00", false},
	} {
		if ValidSchedule(c.hours, c.freshness, c.daily) != c.want {
			t.Errorf("unexpected validation for %+v", c)
		}
	}
}
