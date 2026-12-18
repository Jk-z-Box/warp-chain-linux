package scanner

import (
	"testing"
	"time"
)

func TestShouldReprobeWarp0MTU(t *testing.T) {
	now := time.Unix(1800000000, 0)

	if shouldReprobeWarp0MTU(false, 1280, 12, time.Time{}, now) {
		t.Fatal("expected autoMTU=false to skip reprobe")
	}
	if shouldReprobeWarp0MTU(true, 1400, 12, time.Time{}, now) {
		t.Fatal("expected curMTU=1400 (>1280) to skip reprobe")
	}
	if shouldReprobeWarp0MTU(true, 1280, 11, time.Time{}, now) {
		t.Fatal("expected healthyStreak=11 (<12) to skip reprobe")
	}
	if !shouldReprobeWarp0MTU(true, 1280, 12, time.Time{}, now) {
		t.Fatal("expected healthyStreak=12 with zero lastProbeAt to trigger reprobe")
	}
	if shouldReprobeWarp0MTU(true, 1280, 12, now.Add(-10*time.Minute), now) {
		t.Fatal("expected recent probe (10m ago) to be rate-limited")
	}
	if !shouldReprobeWarp0MTU(true, 1280, 12, now.Add(-31*time.Minute), now) {
		t.Fatal("expected expired cooldown (31m ago) to allow reprobe")
	}
}
