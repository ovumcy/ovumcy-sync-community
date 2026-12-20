package api

import "testing"

func TestRegisterFailureRateLimitCount(t *testing.T) {
	if got := registerFailureRateLimitCount(5); got != 5*registerFailureRateLimitMultiplier {
		t.Fatalf("count 5 -> %d, want %d", got, 5*registerFailureRateLimitMultiplier)
	}
	for _, count := range []int{0, -3} {
		if got := registerFailureRateLimitCount(count); got != count {
			t.Fatalf("count %d -> %d, want untouched", count, got)
		}
	}
	huge := int(^uint(0)>>1) - 1
	if got := registerFailureRateLimitCount(huge); got != huge {
		t.Fatalf("overflow-prone count was multiplied: %d", got)
	}
}
