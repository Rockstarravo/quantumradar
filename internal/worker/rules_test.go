package worker

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Rockstarravo/quantumradar/internal/knowledge"
)

// A worker whose built-in rules fail their check never starts, and never
// reaches its database.
func TestWorkerRefusesToStartWithoutItsRules(t *testing.T) {
	loadRules = func() (*knowledge.Ruleset, error) { return nil, knowledge.ErrDigestMismatch }
	t.Cleanup(func() { loadRules = knowledge.Baseline })
	var logs bytes.Buffer
	code := Run(context.Background(), "postgres://nobody@127.0.0.1:1/none", time.Second, time.Minute, &logs)
	if code != 1 || logs.String() != "error: the built-in assessment rules cannot be used: "+knowledge.ErrDigestMismatch.Error()+"\n" {
		t.Fatalf("%d %q", code, logs.String())
	}
	if strings.Contains(logs.String(), "database") {
		t.Fatal("reached the database")
	}
}
