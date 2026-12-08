package agent

import "testing"

func TestDeriveFallbackCharterDoesNotDuplicateConstraints(t *testing.T) {
	// With nil AssetStore and nil ExplorationStore, fallback charter stays empty.
	c := deriveFallbackCharter(nil, nil, 0)
	if len(c.TestingBounds) != 0 {
		t.Fatalf("expected empty TestingBounds, got %v", c.TestingBounds)
	}
}
