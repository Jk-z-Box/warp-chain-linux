package sysnet

import (
	"reflect"
	"testing"
)

func TestParseWGHandshakeOutput(t *testing.T) {
	ts, ok := parseWGHandshakeOutput("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\t1796844331\n")
	if !ok || ts != 1796844331 {
		t.Fatalf("expected (1796844331, true), got (%d, %v)", ts, ok)
	}

	// Multiple peers -> picks latest non-zero timestamp
	ts2, ok2 := parseWGHandshakeOutput("peerA\t1700000100\npeerB\t1796844500\n")
	if !ok2 || ts2 != 1796844500 {
		t.Fatalf("expected (1796844500, true), got (%d, %v)", ts2, ok2)
	}

	// Zero handshake timestamp -> false
	if _, okZero := parseWGHandshakeOutput("peerA\t0\n"); okZero {
		t.Fatal("expected zero timestamp to return ok=false")
	}

	// Empty / malformed -> false
	if _, okEmpty := parseWGHandshakeOutput("\n   \n"); okEmpty {
		t.Fatal("expected empty output to return ok=false")
	}
}

func TestWarp0MTUCandidatesAndParseDev(t *testing.T) {
	if got := ComputeSafeMaxWarp0MTU(1500, "162.159.192.1"); got != 1420 {
		t.Fatalf("outer 1500 v4: got %d, want 1420", got)
	}
	if got := ComputeSafeMaxWarp0MTU(1500, "2606:4700:d1::1"); got != 1400 {
		t.Fatalf("outer 1500 v6: got %d, want 1400", got)
	}
	if got := ComputeSafeMaxWarp0MTU(1460, "2606:4700:d1::1"); got != 1360 {
		t.Fatalf("outer 1460 v6: got %d, want 1360", got)
	}
	if got := ComputeSafeMaxWarp0MTU(1280, "2606:4700:d1::1"); got != 1280 {
		t.Fatalf("outer 1280 clamp: got %d, want 1280", got)
	}
	if got := ComputeSafeMaxWarp0MTU(0, "162.159.192.1"); got != 1420 {
		t.Fatalf("outer 0 fallback: got %d, want 1420", got)
	}

	c6 := BuildWarp0MTUCandidates(1500, "2606:4700:d1::1")
	wantC6 := []int{1400, 1380, 1340, 1280}
	if !reflect.DeepEqual(c6, wantC6) {
		t.Fatalf("BuildWarp0MTUCandidates(1500, v6) = %v, want %v", c6, wantC6)
	}

	cGCP := BuildWarp0MTUCandidates(1460, "2606:4700:d1::1")
	wantCGCP := []int{1360, 1340, 1280}
	if !reflect.DeepEqual(cGCP, wantCGCP) {
		t.Fatalf("BuildWarp0MTUCandidates(1460, v6) = %v, want %v", cGCP, wantCGCP)
	}

	if dev := parseRouteDev("2606:4700:d1::1 from :: dev eth0 proto kernel src 2a01::1 metric 100"); dev != "eth0" {
		t.Fatalf("parseRouteDev got %q, want eth0", dev)
	}
	if dev := parseRouteDev("no device token here"); dev != "" {
		t.Fatalf("parseRouteDev empty mismatch: got %q", dev)
	}
}
