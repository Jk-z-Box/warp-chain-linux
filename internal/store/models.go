package store

import "time"

type EndpointSource struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Type         string    `json:"type"` // builtin_cidr | github_url | custom
	URLOrContent string    `json:"url_or_content"`
	Enabled      bool      `json:"enabled"`
	LastSyncAt   int64     `json:"last_sync_at"`
	LastCount    int       `json:"last_count"`
	LastError    string    `json:"last_error"`
	CreatedAt    int64     `json:"created_at"`
}

type Endpoint struct {
	ID            int64   `json:"id"`
	IP            string  `json:"ip"`
	Port          int     `json:"port"`
	IPVersion     int     `json:"ip_version"` // 4 | 6
	Transport     string  `json:"transport"`  // h3 | h2
	SNI           string  `json:"sni"`
	Colo          string  `json:"colo"`
	Country       string  `json:"country"`
	SeenAs        string  `json:"seen_as"`
	RTTMs         float64 `json:"rtt_ms"`
	TunRTTMs      float64 `json:"tun_rtt_ms"`
	LossPct       float64 `json:"loss_pct"`
	JitterMs      float64 `json:"jitter_ms"`
	SpeedMbps     float64 `json:"speed_mbps"`
	E2ERTTMs      float64 `json:"e2e_rtt_ms"`
	Score         float64 `json:"score"`
	CheckTier         string  `json:"check_tier"` // FULL | MEDIUM | LIGHT
	Status            string  `json:"status"`     // active | standby | candidate | cooldown | banned
	Pinned            bool    `json:"pinned"`
	FailCount         int     `json:"fail_count"`
	SuccessStreak     int     `json:"success_streak"`
	CooldownUntil     int64   `json:"cooldown_until"`
	LastCheckedAt     int64   `json:"last_checked_at"`
	SourceID          int64   `json:"source_id"`
	InPool            bool    `json:"in_pool"`
	PoolRole          string  `json:"pool_role"` // "" | "pool" | "exempt"
	RecoverySuccesses int     `json:"recovery_successes"`
	ExemptSamples     int     `json:"exempt_samples"`
	ExemptCooldowns   int     `json:"exempt_cooldowns"`
	ExemptWindowStart int64   `json:"exempt_window_start"`
}

type EndpointHistory struct {
	ID         int64   `json:"id"`
	EndpointID int64   `json:"endpoint_id"`
	RTTMs      float64 `json:"rtt_ms"`
	LossPct    float64 `json:"loss_pct"`
	SpeedMbps  float64 `json:"speed_mbps"`
	Score      float64 `json:"score"`
	RecordedAt int64   `json:"recorded_at"`
}

type Outbound struct {
	ID              int64   `json:"id"`
	Tag             string  `json:"tag"`
	Name            string  `json:"name"`
	Protocol        string  `json:"protocol"` // vmess|vless|trojan|shadowsocks|socks|http|hysteria2|tuic|wireguard|warp_direct
	Enabled         bool    `json:"enabled"`
	DetourWarp      bool    `json:"detour_warp"`
	ConfigJSON      string  `json:"config_json"`
	RawURI          string  `json:"raw_uri"`
	LastRTTMs       float64 `json:"last_rtt_ms"`
	LastExitIP      string  `json:"last_exit_ip"`
	LastExitCountry string  `json:"last_exit_country"`
	LastTestedAt    int64   `json:"last_tested_at"`
	LastError       string  `json:"last_error"`
	SubGroup        string  `json:"sub_group"`
	CreatedAt       int64   `json:"created_at"`
}

type OutboundGroup struct {
	ID             int64  `json:"id"`
	Tag            string `json:"tag"`
	Name           string `json:"name"`
	Type           string `json:"type"` // selector | urltest
	MemberTagsJSON string `json:"member_tags_json"`
	DefaultTag     string `json:"default_tag"`
	TestURL        string `json:"test_url"`
	IntervalSec    int    `json:"interval_sec"`
	CreatedAt      int64  `json:"created_at"`
}

type Inbound struct {
	ID                int64  `json:"id"`
	Tag               string `json:"tag"`
	Name              string `json:"name"`
	Protocol          string `json:"protocol"` // vmess|vless|trojan|shadowsocks|hysteria2|tuic|mixed
	Listen            string `json:"listen"`
	Port              int    `json:"port"`
	ExternalHost      string `json:"external_host"`
	ExternalPort      int    `json:"external_port"`
	Enabled           bool   `json:"enabled"`
	TargetOutboundTag string `json:"target_outbound_tag"`
	ConfigJSON        string `json:"config_json"`
	UsersJSON         string `json:"users_json"`
	TrafficUp         int64  `json:"traffic_up"`
	TrafficDown       int64  `json:"traffic_down"`
	CreatedAt         int64  `json:"created_at"`
}

type SwitchEvent struct {
	ID           int64  `json:"id"`
	FromEndpoint string `json:"from_endpoint"`
	ToEndpoint   string `json:"to_endpoint"`
	Reason       string `json:"reason"`
	CreatedAt    int64  `json:"created_at"`
}

func NowUnix() int64 {
	return time.Now().Unix()
}
