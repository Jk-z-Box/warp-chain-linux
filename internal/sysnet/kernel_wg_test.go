package sysnet

import "testing"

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
