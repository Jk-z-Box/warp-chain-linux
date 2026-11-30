package scanner

import (
	"testing"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
)

func TestUnlockParsers(t *testing.T) {
	// Gemini
	st, ok, reg, _ := parseGeminiBody(200, `window.WIZ = [2,1,200,"USA"]; [45631641,null,true]`)
	if !ok || st != "unlocked" || reg != "US" {
		t.Fatalf("expected Gemini US unlocked, got status=%s ok=%v reg=%s", st, ok, reg)
	}
	st2, ok2, reg2, _ := parseGeminiBody(200, `window.WIZ = [2,1,200,"CHN"];`)
	if ok2 || st2 != "blocked" || reg2 != "CN" {
		t.Fatalf("expected Gemini CHN blocked, got status=%s ok=%v reg=%s", st2, ok2, reg2)
	}

	// Netflix
	if r := parseNetflixOriginRegion("http://www.netflix.com/sg/title/81280792"); r != "SG" {
		t.Fatalf("expected SG netflix region, got %s", r)
	}
	if r := parseNetflixOriginRegion("http://www.netflix.com/title/81280792"); r != "US" {
		t.Fatalf("expected default US netflix region, got %s", r)
	}

	// YouTube
	ytSt, ytOK, ytReg, _ := parseYouTubeBody(200, `{"INNERTUBE_CONTEXT_GL":"JP"}`)
	if !ytOK || ytSt != "unlocked" || ytReg != "JP" {
		t.Fatalf("expected YT JP unlocked, got %s %v %s", ytSt, ytOK, ytReg)
	}
	ytSt2, ytOK2, _, _ := parseYouTubeBody(200, `{"INNERTUBE_CONTEXT_GL":"US"} YouTube Premium is not available in your country`)
	if ytOK2 || ytSt2 != "blocked" {
		t.Fatalf("expected YT blocked despite GL=US when unavailable text present, got %s %v", ytSt2, ytOK2)
	}

	// Disney+
	dSt, dOK, dReg, _ := parseDisneyLocation(302, "https://www.disneyplus.com/en-sg")
	if !dOK || dSt != "unlocked" || dReg != "SG" {
		t.Fatalf("expected Disney SG unlocked, got %s %v %s", dSt, dOK, dReg)
	}
	dSt2, dOK2, _, _ := parseDisneyLocation(302, "https://www.disneyplus.com/welcome/unavailable")
	if dOK2 || dSt2 != "blocked" {
		t.Fatalf("expected Disney unavailable blocked, got %s %v", dSt2, dOK2)
	}
}

func TestEvaluateUnlockRequirement(t *testing.T) {
	services := []ServiceUnlockResult{
		{ID: "chatgpt", Unlocked: true, Status: "unlocked"},
		{ID: "netflix", Unlocked: false, Status: "blocked"},
		{ID: "youtube", Unlocked: true, Status: "unlocked"},
	}

	// Empty required list -> always passes
	if ok, _ := EvaluateUnlockRequirement(services, config.UnlockMonitorConfig{RequiredServices: nil}); !ok {
		t.Fatal("empty required_services should pass")
	}

	// Mode "any": netflix fails -> failed
	okAny, failed := EvaluateUnlockRequirement(services, config.UnlockMonitorConfig{
		RequiredServices: []string{"chatgpt", "netflix"},
		TriggerMode:      "any",
	})
	if okAny || len(failed) != 1 || failed[0] != "netflix" {
		t.Fatalf("expected trigger_mode=any fail=[netflix], got ok=%v failed=%v", okAny, failed)
	}

	// Mode "all": chatgpt unlocked -> still passes
	okAll, _ := EvaluateUnlockRequirement(services, config.UnlockMonitorConfig{
		RequiredServices: []string{"chatgpt", "netflix"},
		TriggerMode:      "all",
	})
	if !okAll {
		t.Fatal("expected trigger_mode=all to pass when at least one required service unlocks")
	}

	// Dual-stack policies
	dualSvcs := []ServiceUnlockResult{
		{
			ID:     "gemini",
			Status: "unlocked",
			IPv4:   StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "NL"},
			IPv6:   StackUnlockResult{Status: "blocked", Unlocked: false, Region: "IR"},
		},
	}
	if ok, _ := EvaluateUnlockRequirement(dualSvcs, config.UnlockMonitorConfig{
		RequiredServices: []string{"gemini"},
		StackPolicy:      "either",
	}); !ok {
		t.Fatal("stack_policy=either should pass when v4 unlocked and v6 blocked")
	}
	if ok, _ := EvaluateUnlockRequirement(dualSvcs, config.UnlockMonitorConfig{
		RequiredServices: []string{"gemini"},
		StackPolicy:      "both",
	}); ok {
		t.Fatal("stack_policy=both should fail when v6 blocked")
	}
	if ok, _ := EvaluateUnlockRequirement(dualSvcs, config.UnlockMonitorConfig{
		RequiredServices: []string{"gemini"},
		StackPolicy:      "ipv4",
	}); !ok {
		t.Fatal("stack_policy=ipv4 should pass when v4 unlocked")
	}
	if ok, _ := EvaluateUnlockRequirement(dualSvcs, config.UnlockMonitorConfig{
		RequiredServices: []string{"gemini"},
		StackPolicy:      "ipv6",
	}); ok {
		t.Fatal("stack_policy=ipv6 should fail when v6 blocked")
	}
}
