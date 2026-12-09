package scanner

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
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
	st3, ok3, reg3, _ := parseGeminiBody(200, `window.WIZ = [2,1,200,"SGP"];`)
	if !ok3 || st3 != "unlocked" || reg3 != "SG" {
		t.Fatalf("expected Gemini SGP unlocked, got status=%s ok=%v reg=%s", st3, ok3, reg3)
	}
	st4, ok4, reg4, _ := parseGeminiBody(200, `window.WIZ = [2,1,200,"SWE"];`)
	if !ok4 || st4 != "unlocked" || reg4 != "SE" {
		t.Fatalf("expected Gemini SWE unlocked SE, got status=%s ok=%v reg=%s", st4, ok4, reg4)
	}
	st5, ok5, reg5, _ := parseGeminiBody(200, `[45631641,null,true]`)
	if !ok5 || st5 != "unlocked" || reg5 != "" {
		t.Fatalf("expected Gemini flag without ISO to leave region empty, got status=%s ok=%v reg=%q", st5, ok5, reg5)
	}

	// Netflix
	if r := parseNetflixRegion("http://www.netflix.com/title/81280792", "https://www.netflix.com/sg/title/81280792"); r != "SG" {
		t.Fatalf("expected SG netflix region from final URL, got %q", r)
	}
	if r := parseNetflixRegion("", "https://www.netflix.com/nl-en/title/81280792"); r != "NL" {
		t.Fatalf("expected NL netflix region from nl-en locale, got %q", r)
	}
	if r := parseNetflixRegion("http://www.netflix.com/title/81280792", "https://www.netflix.com/title/81280792"); r != "US" {
		t.Fatalf("expected US netflix region for bare /title/ URL, got %q", r)
	}
	if r := parseNetflixRegion(""); r != "" {
		t.Fatalf("expected empty netflix region when URL is empty, got %q", r)
	}

	// YouTube
	ytSt, ytOK, ytReg, _ := parseYouTubeBody(200, `{"INNERTUBE_CONTEXT_GL":"JP"}`)
	if !ytOK || ytSt != "unlocked" || ytReg != "JP" {
		t.Fatalf("expected YT JP unlocked, got %s %v %s", ytSt, ytOK, ytReg)
	}
	ytHK, ytHKOK, ytHKReg, _ := parseYouTubeBody(200, `{"INNERTUBE_CONTEXT_GL":"HK"}`)
	if !ytHKOK || ytHK != "unlocked" || ytHKReg != "HK" {
		t.Fatalf("expected YT HK unlocked, got %s %v %s", ytHK, ytHKOK, ytHKReg)
	}
	ytSt2, ytOK2, ytReg2, _ := parseYouTubeBody(200, `{"INNERTUBE_CONTEXT_GL":"US"} YouTube Premium is not available in your country`)
	if ytOK2 || ytSt2 != "blocked" || ytReg2 != "" {
		t.Fatalf("expected YT blocked with cleared fallback US region, got %s %v reg=%q", ytSt2, ytOK2, ytReg2)
	}
	ytRU, ytRUOK, ytRUReg, _ := parseYouTubeBody(200, `{"INNERTUBE_CONTEXT_GL":"RU"} YouTube Premium is not available in your country`)
	if ytRUOK || ytRU != "blocked" || ytRUReg != "RU" {
		t.Fatalf("expected YT RU blocked preserving RU, got %s %v reg=%q", ytRU, ytRUOK, ytRUReg)
	}
	ytNoGL, ytNoGLOK, ytNoGLReg, _ := parseYouTubeBody(200, `<html>ok</html>`)
	if !ytNoGLOK || ytNoGL != "unlocked" || ytNoGLReg != "" {
		t.Fatalf("expected YT HTTP 200 without GL to keep region empty, got %s %v reg=%q", ytNoGL, ytNoGLOK, ytNoGLReg)
	}

	// Disney+ BAMGrid
	dSt, dOK, dReg, _ := parseDisneyBAMGridResponse(200, []byte(`{"data":{"registerDevice":{"grant":{"assertion":"abc"}}},"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"SG"}}}}}`))
	if !dOK || dSt != "unlocked" || dReg != "SG" {
		t.Fatalf("expected Disney SG unlocked, got %s %v %q", dSt, dOK, dReg)
	}
	dSt2, dOK2, dReg2, _ := parseDisneyBAMGridResponse(200, []byte(`{"data":null,"errors":[{"message":"Forbidden location","extensions":{"code":"token.service.unauthorized.client"}}],"extensions":{"sdk":{"session":null}}}`))
	if dOK2 || dSt2 != "blocked" || dReg2 != "" {
		t.Fatalf("expected Disney Forbidden location blocked, got %s %v %q", dSt2, dOK2, dReg2)
	}
	dSt3, dOK3, dReg3, _ := parseDisneyBAMGridResponse(200, []byte(`{"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"RU"}}}}}`))
	if dOK3 || dSt3 != "blocked" || dReg3 != "RU" {
		t.Fatalf("expected Disney RU unsupported blocked, got %s %v %q", dSt3, dOK3, dReg3)
	}

	// TikTok
	ttSG, ttSGOK, ttSGReg, _ := parseTikTokBody(200, `{"__DEFAULT_SCOPE__":{"webapp.app-context":{"language":"en","region":"SG","appId":1180}}}`)
	if !ttSGOK || ttSG != "unlocked" || ttSGReg != "SG" {
		t.Fatalf("expected TikTok SG unlocked, got %s %v %q", ttSG, ttSGOK, ttSGReg)
	}
	ttNL, ttNLOK, ttNLReg, _ := parseTikTokBody(200, `{"__DEFAULT_SCOPE__":{"webapp.app-context":{"language":"en","region":"NL","appId":1233}}}`)
	if !ttNLOK || ttNL != "unlocked" || ttNLReg != "NL" {
		t.Fatalf("expected TikTok NL unlocked, got %s %v %q", ttNL, ttNLOK, ttNLReg)
	}
	for _, blockedReg := range []string{"HK", "CN", "IN"} {
		bSt, bOK, bReg, _ := parseTikTokBody(200, `{"webapp.app-context":{"region":"`+blockedReg+`"}}`)
		if bOK || bSt != "blocked" || bReg != blockedReg {
			t.Fatalf("expected TikTok %s blocked, got %s %v %q", blockedReg, bSt, bOK, bReg)
		}
	}
	ttWAF, ttWAFOK, _, _ := parseTikTokBody(200, `<html><script id="slardar-config">{"slardarClient":"SlardarWAF"}</script></html>`)
	if ttWAFOK || ttWAF != "error" {
		t.Fatalf("expected TikTok SlardarWAF error, got %s %v", ttWAF, ttWAFOK)
	}
	tt403, tt403OK, _, _ := parseTikTokBody(403, `Forbidden`)
	if tt403OK || tt403 != "blocked" {
		t.Fatalf("expected TikTok 403 blocked, got %s %v", tt403, tt403OK)
	}
}

func TestAggregateDualStackUnlock(t *testing.T) {
	meta := unlockServiceMeta{ID: "gemini", Name: "Google Gemini", Category: "ai"}

	// stackPolicy=ipv6 must show v6 status & region, never bleed v4 blocked CN
	resV6 := aggregateDualStackUnlock(
		meta,
		StackUnlockResult{Status: "blocked", Unlocked: false, Region: "CN"},
		StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "SG"},
		"dual", "ipv6",
	)
	if !resV6.Unlocked || resV6.Status != "unlocked" || resV6.Region != "SG" {
		t.Fatalf("ipv6 policy bled wrong status/region: %+v", resV6)
	}

	// stackPolicy=ipv6 when v6 errored must report v6 error and empty region
	resV6Err := aggregateDualStackUnlock(
		meta,
		StackUnlockResult{Status: "blocked", Unlocked: false, Region: "CN"},
		StackUnlockResult{Status: "error", Unlocked: false, Region: ""},
		"dual", "ipv6",
	)
	if resV6Err.Unlocked || resV6Err.Status != "error" || resV6Err.Region != "" {
		t.Fatalf("ipv6 error policy bled v4: %+v", resV6Err)
	}

	// stackPolicy=either must take unlocked stack region (NL), not blocked v4 (IR)
	resEither := aggregateDualStackUnlock(
		meta,
		StackUnlockResult{Status: "blocked", Unlocked: false, Region: "IR"},
		StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "NL"},
		"dual", "either",
	)
	if !resEither.Unlocked || resEither.Status != "unlocked" || resEither.Region != "NL" {
		t.Fatalf("either policy bled blocked v4 region: %+v", resEither)
	}

	// stackPolicy=both with differing unlocked regions combines v4/v6
	resBoth := aggregateDualStackUnlock(
		meta,
		StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "US"},
		StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "SG"},
		"dual", "both",
	)
	if !resBoth.Unlocked || resBoth.Status != "unlocked" || resBoth.Region != "US/SG" {
		t.Fatalf("both policy mismatch: %+v", resBoth)
	}

	// stackPolicy=both with only v6 unlocked -> partial + SG
	resPartial := aggregateDualStackUnlock(
		meta,
		StackUnlockResult{Status: "blocked", Unlocked: false, Region: "CN"},
		StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "SG"},
		"dual", "both",
	)
	if resPartial.Unlocked || resPartial.Status != "partial" || resPartial.Region != "SG" {
		t.Fatalf("partial policy mismatch: %+v", resPartial)
	}

	// IPv4-only site (e.g. TikTok: v6=unsupported) passes under ipv6/both/either/ipv4 when v4 unlocked
	ttMeta := unlockServiceMeta{ID: "tiktok", Name: "TikTok", Category: "streaming"}
	for _, pol := range []string{"ipv6", "both", "either", "ipv4"} {
		resTT := aggregateDualStackUnlock(
			ttMeta,
			StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "SG"},
			StackUnlockResult{Status: "unsupported", Unlocked: false, Detail: "no IPv6 record"},
			"dual", pol,
		)
		if !resTT.Unlocked || resTT.Status != "unlocked" || resTT.Region != "SG" {
			t.Fatalf("ipv4-only site failed under policy=%s: %+v", pol, resTT)
		}
	}
	// IPv4-only site blocked under ipv6 policy should report blocked + HK
	resTTBlocked := aggregateDualStackUnlock(
		ttMeta,
		StackUnlockResult{Status: "blocked", Unlocked: false, Region: "HK"},
		StackUnlockResult{Status: "unsupported", Unlocked: false, Detail: "no IPv6 record"},
		"dual", "ipv6",
	)
	if resTTBlocked.Unlocked || resTTBlocked.Status != "blocked" || resTTBlocked.Region != "HK" {
		t.Fatalf("ipv4-only blocked site mismatch under ipv6 policy: %+v", resTTBlocked)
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

	// IPv4-only service (TikTok: v6 unsupported) in EvaluateUnlockRequirement
	ttSvcs := []ServiceUnlockResult{
		{
			ID:       "tiktok",
			Unlocked: true,
			Status:   "unlocked",
			IPv4:     StackUnlockResult{Status: "unlocked", Unlocked: true, Region: "SG"},
			IPv6:     StackUnlockResult{Status: "unsupported", Unlocked: false, Detail: "no IPv6 record"},
		},
	}
	for _, pol := range []string{"ipv6", "both", "either", "ipv4"} {
		if ok, _ := EvaluateUnlockRequirement(ttSvcs, config.UnlockMonitorConfig{
			RequiredServices: []string{"tiktok"},
			StackPolicy:      pol,
		}); !ok {
			t.Fatalf("EvaluateUnlockRequirement should pass IPv4-only TikTok under policy=%s", pol)
		}
	}
}

func TestDetectUnlockRateLimit(t *testing.T) {
	// Under ipv6 policy, v4 sorry/index must NOT trigger backoff when v6 is unlocked
	if r := detectUnlockRateLimit([]ServiceUnlockResult{
		{
			ID:       "gemini",
			Unlocked: true,
			IPv4:     StackUnlockResult{Status: "error", Detail: `Get "https://www.google.com/sorry/index?continue=..."`},
			IPv6:     StackUnlockResult{Status: "unlocked", Unlocked: true, Detail: "HTTP 200 (SG)"},
		},
	}, "ipv6"); r != "" {
		t.Fatalf("ipv6 policy should ignore v4 sorry error when v6 succeeded, got %q", r)
	}

	// Under ipv6 policy, v6 sorry/index MUST trigger backoff
	if r := detectUnlockRateLimit([]ServiceUnlockResult{
		{
			ID:   "gemini",
			IPv4: StackUnlockResult{Status: "blocked", Detail: "restricted region CHN"},
			IPv6: StackUnlockResult{Status: "error", Detail: `Get "https://www.google.com/sorry/index?continue=..."`},
		},
	}, "ipv6"); r == "" {
		t.Fatal("expected google sorry rate limit detection on active ipv6 stack")
	}

	// Under ipv6 policy, IPv4-only service (TikTok: v6 unsupported) checks v4 WAF
	if r := detectUnlockRateLimit([]ServiceUnlockResult{
		{
			ID:   "tiktok",
			IPv4: StackUnlockResult{Status: "error", Detail: "WAF/captcha challenge"},
			IPv6: StackUnlockResult{Status: "unsupported", Detail: "no IPv6 record"},
		},
	}, "ipv6"); r == "" {
		t.Fatal("expected tiktok waf rate limit detection on ipv4-only service under ipv6 policy")
	}

	// Under either policy, if overall Unlocked is true, ignored stack error does not trigger backoff
	if r := detectUnlockRateLimit([]ServiceUnlockResult{
		{
			ID:       "youtube",
			Unlocked: true,
			IPv4:     StackUnlockResult{Status: "error", Detail: "consent/captcha page"},
			IPv6:     StackUnlockResult{Status: "unlocked", Unlocked: true, Detail: "HTTP 200 (GL=SG)"},
		},
	}, "either"); r != "" {
		t.Fatalf("either policy should ignore error on unused stack when unlocked, got %q", r)
	}

	// Under both policy, any stack hitting 429 triggers backoff
	if r := detectUnlockRateLimit([]ServiceUnlockResult{
		{
			ID:       "netflix",
			Unlocked: false,
			IPv4:     StackUnlockResult{Status: "error", Detail: "HTTP 429 too many requests"},
			IPv6:     StackUnlockResult{Status: "unlocked", Unlocked: true, Detail: "Full library"},
		},
	}, "both"); r == "" {
		t.Fatal("expected 429 rate limit detection under both policy")
	}

	if r := detectUnlockRateLimit([]ServiceUnlockResult{
		{ID: "gemini", IPv4: StackUnlockResult{Status: "blocked", Detail: "restricted region CHN"}, IPv6: StackUnlockResult{Status: "unlocked", Detail: "HTTP 200 (SG)"}},
	}, "both"); r != "" {
		t.Fatalf("normal blocked/unlocked should not trigger rate limit, got %q", r)
	}
}

func TestSlotUnlockGateAndBackoff(t *testing.T) {
	ep := store.Endpoint{IP: "2606:4700:103::1", Port: 8443, Transport: "h2"}
	slot := usque.SlotInfo{Index: 2, Tag: "warp-slot-2", Port: 10802, Endpoint: &ep}
	snap := config.ConfigData{}
	snap.Scanner.UnlockMonitor = config.UnlockMonitorConfig{
		Enabled:          true,
		SwitchGate:       true,
		RequiredServices: []string{"chatgpt", "netflix"},
	}

	m := &Monitor{
		unlock: UnlockReport{
			CheckedAt:      time.Now().Unix(),
			RequiredPassed: true,
		},
		slotUnlockCache:      make(map[string]slotUnlockCacheEntry),
		slotPrecheckInflight: make(map[string]bool),
	}

	// Cached passed slot -> allow switch
	m.recordSlotUnlockCache(&ep, true, nil)
	if !m.CheckSlotUnlockGate(slot, snap) {
		t.Fatal("expected cached passed slot to pass CheckSlotUnlockGate")
	}

	// Cached failed slot -> veto merit switch while current primary is passing
	m.recordSlotUnlockCache(&ep, false, []string{"netflix"})
	if m.CheckSlotUnlockGate(slot, snap) {
		t.Fatal("expected cached failed slot to be blocked by CheckSlotUnlockGate")
	}

	// If current primary is failing unlock, gate must allow switching even if slot failed cache
	m.unlockMu.Lock()
	m.unlock.RequiredPassed = false
	m.unlockMu.Unlock()
	if !m.CheckSlotUnlockGate(slot, snap) {
		t.Fatal("expected CheckSlotUnlockGate to allow switching away from failing primary")
	}
	m.unlockMu.Lock()
	m.unlock.RequiredPassed = true
	m.unlockMu.Unlock()

	// SwitchGate disabled -> always allow
	snapNoGate := snap
	snapNoGate.Scanner.UnlockMonitor.SwitchGate = false
	if !m.CheckSlotUnlockGate(slot, snapNoGate) {
		t.Fatal("expected SwitchGate=false to allow switch")
	}

	// Backoff active on same exit scope, clears when exit IP changes
	m.mu.Lock()
	m.exitIPv4 = "104.28.1.1"
	m.exitIPv6 = "2a09:bac1::1"
	m.mu.Unlock()
	scope := m.currentUnlockScopeKey()
	m.unlockTriggerMu.Lock()
	m.unlockBackoffScopeKey = scope
	m.unlockBackoffUntil = time.Now().Add(3 * time.Minute)
	m.unlockBackoffStreak = 1
	m.unlockTriggerMu.Unlock()
	m.unlockMu.Lock()
	m.unlock.BackoffReason = "Google 验证码/频控限流"
	m.unlockMu.Unlock()

	if active, _, reason := m.IsUnlockBackoffActive(); !active || reason == "" {
		t.Fatalf("expected active backoff on same scope, got active=%v reason=%q", active, reason)
	}

	// Simulate exit IP change -> backoff auto-clears
	m.mu.Lock()
	m.exitIPv6 = "2a09:bac1::2"
	m.mu.Unlock()
	if active, _, _ := m.IsUnlockBackoffActive(); active {
		t.Fatal("expected backoff to clear when exit IP changes")
	}
}

func TestHostEgressProbeTargetAndStickyExclusion(t *testing.T) {
	// Verify HostEgressProbeTarget builds an HTTP client without error
	c := newStackUnlockHTTPClient(HostEgressProbeTarget, 4, 3*time.Second, true, newDoHResolverCache(HostEgressProbeTarget, "dual"))
	if c == nil || c.Transport == nil {
		t.Fatal("expected non-nil HTTP client for HostEgressProbeTarget")
	}

	// Verify activeUnlockProbeTarget falls back to SOCKS5 when host egress is off
	m := &Monitor{}
	snap := config.ConfigData{}
	snap.Warp.HostEgressEnabled = false
	ep := store.Endpoint{IP: "2606:4700:d0::1", Port: 2408, Transport: "wg"}
	primary := &usque.SlotInfo{Index: 1, Tag: "warp-slot-1", Port: 10801, State: usque.SlotReady, Endpoint: &ep}
	addr, label, gotEP, ok := m.activeUnlockProbeTarget(snap, primary)
	if !ok || addr != "127.0.0.1:10801" || label == "" || gotEP == nil {
		t.Fatalf("unexpected probe target with host_egress=false: ok=%v addr=%q label=%q", ok, addr, label)
	}

	// Verify pickBestWGEndpointExcluding skips excluded endpoint and falls back only when no other exists
	dbPath := filepath.Join(t.TempDir(), "sticky.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	ep1 := store.Endpoint{IP: "2606:4700:d0::10", Port: 2408, IPVersion: 6, Transport: "wg", Status: "verified", Score: 90, TunRTTMs: 5}
	ep2 := store.Endpoint{IP: "2606:4700:d0::20", Port: 500, IPVersion: 6, Transport: "wg", Status: "verified", Score: 85, TunRTTMs: 10}
	if err := st.UpsertEndpoint(&ep1); err != nil {
		t.Fatalf("UpsertEndpoint ep1: %v", err)
	}
	if err := st.UpsertEndpoint(&ep2); err != nil {
		t.Fatalf("UpsertEndpoint ep2: %v", err)
	}
	allEPs, _ := st.ListEndpoints("all", "wg", 10)
	for _, x := range allEPs {
		_ = st.SetEndpointStatus(x.ID, "verified", nil)
	}

	m2 := &Monitor{
		store:   st,
		hasIPv4: true,
		hasIPv6: true,
	}
	cfg := config.ConfigData{}
	cfg.Warp.IPMode = "ipv6"
	cfg.Warp.TransportPref = "wg"

	picked := m2.pickBestWGEndpointExcluding(cfg, endpointKey(ep1))
	if picked == nil || endpointKey(*picked) != endpointKey(ep2) {
		t.Fatalf("expected ep2 when excluding ep1, got %+v", picked)
	}
}
