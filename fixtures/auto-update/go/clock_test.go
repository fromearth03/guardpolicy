package clock

import (
	"testing"
	"time"
)

func TestTimestamp(t *testing.T) {
	if result := Timestamp(time.Unix(42, 0)); result != 42 {
		t.Fatalf("Timestamp returned %d, want 42", result)
	}
}
