package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// An answer over the size limit is refused unread, and the client never
// follows a redirect away from the server it was given.
func TestClientRefusesHugeAnswersAndRedirects(t *testing.T) {
	e := newEnv(t)
	_, c := e.enrolled(t)
	e.faults.queue("/v1/collector/plans", "huge")
	var se *StatusError
	if _, err := c.Plans(context.Background()); !errors.As(err, &se) || se.Code != "response_too_large" {
		t.Fatalf("a huge answer: %v", err)
	}
	e.faults.queue("/v1/collector/plans", "redirect")
	if _, err := c.Plans(context.Background()); err == nil {
		t.Fatal("a redirect was followed")
	}
}

func TestRetrySleepStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (Retry{}).sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled sleep: %v", err)
	}
	if err := (Retry{}).sleep(context.Background(), time.Nanosecond); err != nil {
		t.Fatalf("a short sleep: %v", err)
	}
}
