package usque

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

func TestBuildWGSlotConfigWithRealSingBoxCheck(t *testing.T) {
	singboxBin := "/Users/jason/.gemini/antigravity/scratch/.tools/sing-box"
	if _, err := os.Stat(singboxBin); err != nil {
		t.Skip("local sing-box binary not available")
	}

	acc := WGAccountConfig{
		ID:            "test-id",
		PrivateKey:    "oBZfNqPtJZ/Dxn0ySWwng8AHloDn1RWIMfa4KZQG91c=",
		PeerPublicKey: DefaultWARPWGPeerPubKey,
		IPv4:          "172.16.0.2",
		IPv6:          "2606:4700:110:8555:1352:f7cb:c1f:e0ff",
	}

	tmp := t.TempDir()
	for _, tc := range []struct {
		name   string
		ep     store.Endpoint
		res    []int
		egress string
	}{
		{
			name:   "ipv4-wg-dual",
			ep:     store.Endpoint{IP: "162.159.192.1", Port: 2408, IPVersion: 4, Transport: "wg"},
			res:    []int{1, 2, 3},
			egress: "dual",
		},
		{
			name:   "ipv4-wg-v4only",
			ep:     store.Endpoint{IP: "162.159.192.1", Port: 2408, IPVersion: 4, Transport: "wg"},
			res:    nil,
			egress: "ipv4",
		},
		{
			name:   "ipv6-wg-v6only",
			ep:     store.Endpoint{IP: "2606:4700:d0::a29f:c001", Port: 2408, IPVersion: 6, Transport: "wg"},
			res:    nil,
			egress: "ipv6",
		},
	} {
		doc := BuildWGSlotConfig(10803, tc.ep, acc, 1280, tc.res, tc.egress)
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatalf("%s marshal: %v", tc.name, err)
		}
		p := filepath.Join(tmp, tc.name+".json")
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(singboxBin, "check", "-c", p).CombinedOutput()
		if err != nil {
			t.Fatalf("%s sing-box check failed: %v\n%s\n%s", tc.name, err, string(out), string(b))
		}
	}
}
