package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return nil, fmt.Errorf("mkdir db dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.seedDefaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS endpoint_sources (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			type TEXT NOT NULL,
			url_or_content TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			last_sync_at INTEGER NOT NULL DEFAULT 0,
			last_count INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0,
			UNIQUE(name, type)
		);`,
		`CREATE TABLE IF NOT EXISTS endpoints (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			port INTEGER NOT NULL,
			ip_version INTEGER NOT NULL DEFAULT 4,
			transport TEXT NOT NULL DEFAULT 'h3',
			sni TEXT NOT NULL DEFAULT 'consumer-masque.cloudflareclient.com',
			colo TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			seen_as TEXT NOT NULL DEFAULT '',
			rtt_ms REAL NOT NULL DEFAULT 0,
			tun_rtt_ms REAL NOT NULL DEFAULT 0,
			loss_pct REAL NOT NULL DEFAULT 0,
			jitter_ms REAL NOT NULL DEFAULT 0,
			speed_mbps REAL NOT NULL DEFAULT 0,
			e2e_rtt_ms REAL NOT NULL DEFAULT 0,
			score REAL NOT NULL DEFAULT 0,
			check_tier TEXT NOT NULL DEFAULT 'FULL',
			status TEXT NOT NULL DEFAULT 'candidate',
			pinned INTEGER NOT NULL DEFAULT 0,
			fail_count INTEGER NOT NULL DEFAULT 0,
			success_streak INTEGER NOT NULL DEFAULT 0,
			cooldown_until INTEGER NOT NULL DEFAULT 0,
			last_checked_at INTEGER NOT NULL DEFAULT 0,
			source_id INTEGER NOT NULL DEFAULT 0,
			in_pool INTEGER NOT NULL DEFAULT 0,
			pool_role TEXT NOT NULL DEFAULT '',
			recovery_successes INTEGER NOT NULL DEFAULT 0,
			exempt_samples INTEGER NOT NULL DEFAULT 0,
			exempt_cooldowns INTEGER NOT NULL DEFAULT 0,
			exempt_window_start INTEGER NOT NULL DEFAULT 0,
			UNIQUE(ip, port, transport, sni)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_endpoints_status_score ON endpoints(status, score DESC);`,
		`CREATE TABLE IF NOT EXISTS endpoint_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			endpoint_id INTEGER NOT NULL,
			rtt_ms REAL NOT NULL DEFAULT 0,
			loss_pct REAL NOT NULL DEFAULT 0,
			speed_mbps REAL NOT NULL DEFAULT 0,
			score REAL NOT NULL DEFAULT 0,
			recorded_at INTEGER NOT NULL,
			FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_endpoint_history_ep_time ON endpoint_history(endpoint_id, recorded_at DESC);`,
		`CREATE TABLE IF NOT EXISTS outbounds (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tag TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			protocol TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			detour_warp INTEGER NOT NULL DEFAULT 1,
			config_json TEXT NOT NULL DEFAULT '{}',
			raw_uri TEXT NOT NULL DEFAULT '',
			last_rtt_ms REAL NOT NULL DEFAULT 0,
			last_exit_ip TEXT NOT NULL DEFAULT '',
			last_exit_country TEXT NOT NULL DEFAULT '',
			last_tested_at INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			sub_group TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS outbound_groups (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tag TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			type TEXT NOT NULL DEFAULT 'selector',
			member_tags_json TEXT NOT NULL DEFAULT '[]',
			default_tag TEXT NOT NULL DEFAULT '',
			test_url TEXT NOT NULL DEFAULT 'https://www.gstatic.com/generate_204',
			interval_sec INTEGER NOT NULL DEFAULT 300,
			created_at INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS inbounds (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tag TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			protocol TEXT NOT NULL,
			listen TEXT NOT NULL DEFAULT '0.0.0.0',
			port INTEGER NOT NULL,
			external_host TEXT NOT NULL DEFAULT '',
			external_port INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			target_outbound_tag TEXT NOT NULL DEFAULT 'warp-transport',
			config_json TEXT NOT NULL DEFAULT '{}',
			users_json TEXT NOT NULL DEFAULT '[]',
			traffic_up INTEGER NOT NULL DEFAULT 0,
			traffic_down INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE TABLE IF NOT EXISTS switch_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			from_endpoint TEXT NOT NULL DEFAULT '',
			to_endpoint TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate sqlite: %w", err)
		}
	}

	alterCols := []string{
		`ALTER TABLE endpoints ADD COLUMN in_pool INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE endpoints ADD COLUMN pool_role TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE endpoints ADD COLUMN recovery_successes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE endpoints ADD COLUMN exempt_samples INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE endpoints ADD COLUMN exempt_cooldowns INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE endpoints ADD COLUMN exempt_window_start INTEGER NOT NULL DEFAULT 0`,
	}
	for _, stmt := range alterCols {
		if _, err := s.db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return fmt.Errorf("alter endpoints: %w", err)
			}
		}
	}
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_endpoints_pool ON endpoints(in_pool, pool_role, score DESC)`)
	return nil
}

func (s *Store) seedDefaults() error {
	now := NowUnix()

	// Clean up .1 / ::1 H2 rows that are invalid for MASQUE HTTP/2 (they serve normal HTTPS certs)
	_, _ = s.db.Exec(`DELETE FROM endpoints WHERE transport='h2' AND ip IN ('162.159.197.1','162.159.198.1','162.159.199.1','2606:4700:102::1','2606:4700:103::1','2606:4700:104::1')`)
	// Clean up WG-subnet IPs previously misclassified as MASQUE h2/h3
	_, _ = s.db.Exec(`DELETE FROM endpoints WHERE transport IN ('h2','h3') AND (
		ip LIKE '162.159.192.%' OR ip LIKE '162.159.193.%' OR ip LIKE '162.159.195.%' OR
		ip LIKE '188.114.96.%' OR ip LIKE '188.114.97.%' OR ip LIKE '188.114.98.%' OR ip LIKE '188.114.99.%' OR
		ip LIKE '2606:4700:d0:%' OR ip LIKE '2606:4700:d1:%'
	)`)

	sources := []EndpointSource{
		{
			Name:         "MASQUE Official IPv4 Consumer/Plus",
			Type:         "builtin_cidr",
			URLOrContent: "162.159.198.0/24\n162.159.199.0/24",
			Enabled:      true,
		},
		{
			Name:         "MASQUE Official IPv4 ZeroTrust",
			Type:         "builtin_cidr",
			URLOrContent: "162.159.197.0/24",
			Enabled:      true,
		},
		{
			Name:         "MASQUE Official IPv6 Subnets",
			Type:         "builtin_cidr",
			URLOrContent: "2606:4700:103::/48\n2606:4700:104::/48\n2606:4700:102::/48",
			Enabled:      true,
		},
		{
			Name:         "WARP WireGuard Official IPv4",
			Type:         "builtin_cidr",
			URLOrContent: "162.159.192.0/24\n162.159.193.0/24\n162.159.195.0/24\n188.114.96.0/24\n188.114.97.0/24\n188.114.98.0/24\n188.114.99.0/24",
			Enabled:      true,
		},
		{
			Name:         "WARP WireGuard Official IPv6",
			Type:         "builtin_cidr",
			URLOrContent: "2606:4700:d0::/48\n2606:4700:d1::/48",
			Enabled:      true,
		},
		{
			Name:         "usque-app IPv6 Regional Presets (US/DE/FI)",
			Type:         "preset_domains",
			URLOrContent: "us.v6.free.orangesky.dev\nde.v6.free.orangesky.dev\nfi.v6.free.orangesky.dev\nus.v6.plus.orangesky.dev\nde.v6.plus.orangesky.dev\nfi.v6.plus.orangesky.dev\nus.v6.zt.orangesky.dev\nde.v6.zt.orangesky.dev\nfi.v6.zt.orangesky.dev",
			Enabled:      true,
		},
		{
			Name:         "GitHub ircfspace/endpoint (ip.json)",
			Type:         "github_url",
			URLOrContent: "https://raw.githubusercontent.com/ircfspace/endpoint/main/ip.json",
			Enabled:      true,
		},
		{
			Name:         "GitHub ircfspace/endpoint (v2.json)",
			Type:         "github_url",
			URLOrContent: "https://raw.githubusercontent.com/ircfspace/endpoint/main/v2.json",
			Enabled:      true,
		},
	}
	for _, src := range sources {
		if _, err := s.db.Exec(
			`INSERT OR IGNORE INTO endpoint_sources(name, type, url_or_content, enabled, created_at) VALUES(?, ?, ?, ?, ?)`,
			src.Name, src.Type, src.URLOrContent, boolToInt(src.Enabled), now,
		); err != nil {
			return err
		}
	}

	// Ensure built-in direct WARP pseudo-outbound exists as a selectable target
	if _, err := s.db.Exec(
		`INSERT OR IGNORE INTO outbounds(tag, name, protocol, enabled, detour_warp, config_json, created_at) VALUES('warp-direct', 'WARP 直出 (无二跳)', 'warp_direct', 1, 0, '{}', ?)`,
		now,
	); err != nil {
		return err
	}

	// Seed complete official Cloudflare MASQUE & WireGuard endpoint catalog in one transaction.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO endpoints(ip, port, ip_version, transport, sni, status, check_tier, source_id) VALUES(?, ?, ?, ?, ?, 'candidate', 'FULL', 1)`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()

	insertSeed := func(ip string, port, ver int, trans string) {
		sni := "consumer-masque.cloudflareclient.com"
		if trans == "wg" {
			sni = ""
		}
		_, _ = stmt.Exec(ip, port, ver, trans, sni)
	}

	h3Ports := []int{443, 500, 1701, 2408, 4443, 4500, 8095, 8443}
	h2AltPorts := []int{443, 4443, 8443, 8095, 1701, 500, 4500}

	// 1. Official IPv4 H3 hosts (.1 and .2 across .198, .199, .197) x all 8 official UDP ports
	for _, ip := range []string{
		"162.159.198.2", "162.159.198.1",
		"162.159.199.2", "162.159.199.1",
		"162.159.197.2", "162.159.197.1",
	} {
		for _, p := range h3Ports {
			insertSeed(ip, p, 4, "h3")
		}
	}

	// 2. Official IPv6 H3 hosts (::1 and ::2 across 103, 104, 102) x all 8 official UDP ports
	for _, ip := range []string{
		"2606:4700:103::2", "2606:4700:103::1",
		"2606:4700:104::2", "2606:4700:104::1",
		"2606:4700:102::2", "2606:4700:102::1",
	} {
		for _, p := range h3Ports {
			insertSeed(ip, p, 6, "h3")
		}
	}

	// 3. Full IPv4 H2 pools (.2..254) for Consumer/Plus (198, 199) + ZeroTrust (.2..16 in 197)
	for _, third := range []int{198, 199} {
		for last := 2; last <= 254; last++ {
			insertSeed(fmt.Sprintf("162.159.%d.%d", third, last), 443, 4, "h2")
		}
		for _, p := range h2AltPorts {
			insertSeed(fmt.Sprintf("162.159.%d.2", third), p, 4, "h2")
		}
	}
	for last := 2; last <= 16; last++ {
		insertSeed(fmt.Sprintf("162.159.197.%d", last), 443, 4, "h2")
	}
	for _, p := range h2AltPorts {
		insertSeed("162.159.197.2", p, 4, "h2")
	}

	// 4. Official IPv6 H2 hosts (::2..::10 across 103, 104, 102)
	for _, prefix := range []string{"2606:4700:103::", "2606:4700:104::", "2606:4700:102::"} {
		for last := 2; last <= 10; last++ {
			insertSeed(fmt.Sprintf("%s%x", prefix, last), 443, 6, "h2")
		}
		for _, p := range h2AltPorts {
			insertSeed(prefix+"2", p, 6, "h2")
		}
	}

	// 5. Official WARP WireGuard UDP seeds (IPv4 + IPv6)
	wgSeedPorts := []int{2408, 500, 1701, 4500}
	for _, third := range []int{192, 193, 195} {
		maxHost := 5
		if third != 195 {
			maxHost = 10
		}
		for last := 1; last <= maxHost; last++ {
			for _, p := range wgSeedPorts {
				insertSeed(fmt.Sprintf("162.159.%d.%d", third, last), p, 4, "wg")
			}
		}
	}
	for _, third := range []int{96, 97, 98, 99} {
		for last := 1; last <= 5; last++ {
			for _, p := range wgSeedPorts {
				insertSeed(fmt.Sprintf("188.114.%d.%d", third, last), p, 4, "wg")
			}
		}
	}
	for _, prefix := range []string{"2606:4700:d0::a29f:c00", "2606:4700:d1::a29f:c00"} {
		for last := 1; last <= 5; last++ {
			for _, p := range wgSeedPorts {
				insertSeed(fmt.Sprintf("%s%x", prefix, last), p, 6, "wg")
			}
		}
	}

	return tx.Commit()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- Endpoint Sources ---

func (s *Store) ListSources() ([]EndpointSource, error) {
	rows, err := s.db.Query(`SELECT id, name, type, url_or_content, enabled, last_sync_at, last_count, last_error, created_at FROM endpoint_sources ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EndpointSource
	for rows.Next() {
		var item EndpointSource
		var en int
		if err := rows.Scan(&item.ID, &item.Name, &item.Type, &item.URLOrContent, &en, &item.LastSyncAt, &item.LastCount, &item.LastError, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Enabled = en == 1
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) CreateSource(src *EndpointSource) error {
	if src.CreatedAt == 0 {
		src.CreatedAt = NowUnix()
	}
	res, err := s.db.Exec(
		`INSERT INTO endpoint_sources(name, type, url_or_content, enabled, created_at) VALUES(?, ?, ?, ?, ?)`,
		src.Name, src.Type, src.URLOrContent, boolToInt(src.Enabled), src.CreatedAt,
	)
	if err != nil {
		return err
	}
	src.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateSourceSync(id int64, count int, errMsg string) error {
	_, err := s.db.Exec(
		`UPDATE endpoint_sources SET last_sync_at=?, last_count=?, last_error=? WHERE id=?`,
		NowUnix(), count, errMsg, id,
	)
	return err
}

func (s *Store) ToggleSource(id int64, enabled bool) error {
	_, err := s.db.Exec(`UPDATE endpoint_sources SET enabled=? WHERE id=?`, boolToInt(enabled), id)
	return err
}

func (s *Store) DeleteSource(id int64) error {
	_, err := s.db.Exec(`DELETE FROM endpoint_sources WHERE id=?`, id)
	return err
}

// --- Endpoints ---

const endpointSelectCols = `id, ip, port, ip_version, transport, sni, colo, country, seen_as, rtt_ms, tun_rtt_ms, loss_pct, jitter_ms, speed_mbps, e2e_rtt_ms, score, check_tier, status, pinned, fail_count, success_streak, cooldown_until, last_checked_at, source_id, in_pool, pool_role, recovery_successes, exempt_samples, exempt_cooldowns, exempt_window_start`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEndpoint(sc rowScanner) (Endpoint, error) {
	var ep Endpoint
	var pinned, inPool int
	err := sc.Scan(
		&ep.ID, &ep.IP, &ep.Port, &ep.IPVersion, &ep.Transport, &ep.SNI, &ep.Colo, &ep.Country, &ep.SeenAs,
		&ep.RTTMs, &ep.TunRTTMs, &ep.LossPct, &ep.JitterMs, &ep.SpeedMbps, &ep.E2ERTTMs, &ep.Score,
		&ep.CheckTier, &ep.Status, &pinned, &ep.FailCount, &ep.SuccessStreak, &ep.CooldownUntil,
		&ep.LastCheckedAt, &ep.SourceID, &inPool, &ep.PoolRole, &ep.RecoverySuccesses,
		&ep.ExemptSamples, &ep.ExemptCooldowns, &ep.ExemptWindowStart,
	)
	if err != nil {
		return ep, err
	}
	ep.Pinned = pinned == 1
	ep.InPool = inPool == 1
	return ep, nil
}

func (s *Store) UpsertEndpoint(ep *Endpoint) error {
	if ep.SNI == "" && ep.Transport != "wg" {
		ep.SNI = "consumer-masque.cloudflareclient.com"
	}
	if ep.CheckTier == "" {
		ep.CheckTier = "FULL"
	}
	if ep.Status == "" {
		ep.Status = "candidate"
	}
	_, err := s.db.Exec(`
		INSERT INTO endpoints(ip, port, ip_version, transport, sni, colo, country, seen_as, rtt_ms, tun_rtt_ms, loss_pct, jitter_ms, speed_mbps, e2e_rtt_ms, score, check_tier, status, pinned, fail_count, success_streak, cooldown_until, last_checked_at, source_id, in_pool, pool_role, recovery_successes, exempt_samples, exempt_cooldowns, exempt_window_start)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip, port, transport, sni) DO UPDATE SET
			colo = CASE WHEN excluded.colo != '' THEN excluded.colo ELSE endpoints.colo END,
			country = CASE WHEN excluded.country != '' THEN excluded.country ELSE endpoints.country END,
			seen_as = CASE WHEN excluded.seen_as != '' THEN excluded.seen_as ELSE endpoints.seen_as END,
			rtt_ms = CASE WHEN excluded.rtt_ms > 0 THEN excluded.rtt_ms ELSE endpoints.rtt_ms END,
			tun_rtt_ms = CASE WHEN excluded.tun_rtt_ms > 0 THEN excluded.tun_rtt_ms ELSE endpoints.tun_rtt_ms END,
			loss_pct = excluded.loss_pct,
			jitter_ms = excluded.jitter_ms,
			speed_mbps = CASE WHEN excluded.speed_mbps > 0 THEN excluded.speed_mbps ELSE endpoints.speed_mbps END,
			e2e_rtt_ms = CASE WHEN excluded.e2e_rtt_ms > 0 THEN excluded.e2e_rtt_ms ELSE endpoints.e2e_rtt_ms END,
			score = CASE WHEN excluded.score != 0 THEN excluded.score ELSE endpoints.score END,
			last_checked_at = CASE WHEN excluded.last_checked_at > 0 THEN excluded.last_checked_at ELSE endpoints.last_checked_at END
	`,
		ep.IP, ep.Port, ep.IPVersion, ep.Transport, ep.SNI, ep.Colo, ep.Country, ep.SeenAs,
		ep.RTTMs, ep.TunRTTMs, ep.LossPct, ep.JitterMs, ep.SpeedMbps, ep.E2ERTTMs, ep.Score,
		ep.CheckTier, ep.Status, boolToInt(ep.Pinned), ep.FailCount, ep.SuccessStreak,
		ep.CooldownUntil, ep.LastCheckedAt, ep.SourceID,
		boolToInt(ep.InPool), ep.PoolRole, ep.RecoverySuccesses,
		ep.ExemptSamples, ep.ExemptCooldowns, ep.ExemptWindowStart,
	)
	if err != nil {
		return err
	}
	row := s.db.QueryRow(`SELECT `+endpointSelectCols+` FROM endpoints WHERE ip=? AND port=? AND transport=? AND sni=?`, ep.IP, ep.Port, ep.Transport, ep.SNI)
	fresh, err := scanEndpoint(row)
	if err != nil {
		return err
	}
	*ep = fresh
	return nil
}

func (s *Store) SaveEndpointMetrics(ep *Endpoint) error {
	_, err := s.db.Exec(`
		UPDATE endpoints SET
			colo=?, country=?, seen_as=?, rtt_ms=?, tun_rtt_ms=?, loss_pct=?, jitter_ms=?,
			speed_mbps=?, e2e_rtt_ms=?, score=?, check_tier=?, status=?, pinned=?,
			fail_count=?, success_streak=?, cooldown_until=?, last_checked_at=?,
			in_pool=?, pool_role=?, recovery_successes=?, exempt_samples=?, exempt_cooldowns=?, exempt_window_start=?
		WHERE id=?
	`,
		ep.Colo, ep.Country, ep.SeenAs, ep.RTTMs, ep.TunRTTMs, ep.LossPct, ep.JitterMs,
		ep.SpeedMbps, ep.E2ERTTMs, ep.Score, ep.CheckTier, ep.Status, boolToInt(ep.Pinned),
		ep.FailCount, ep.SuccessStreak, ep.CooldownUntil, ep.LastCheckedAt,
		boolToInt(ep.InPool), ep.PoolRole, ep.RecoverySuccesses,
		ep.ExemptSamples, ep.ExemptCooldowns, ep.ExemptWindowStart, ep.ID,
	)
	return err
}

func (s *Store) ListEndpoints(statusFilter, transportFilter string, limit int) ([]Endpoint, error) {
	query := `SELECT ` + endpointSelectCols + ` FROM endpoints WHERE 1=1`
	var args []any
	switch statusFilter {
	case "", "all":
	case "in_pool":
		query += ` AND in_pool=1 AND status NOT IN ('banned','cooldown')`
	case "exempt":
		query += ` AND in_pool=1 AND pool_role='exempt' AND status NOT IN ('banned','cooldown')`
	case "verified":
		query += ` AND tun_rtt_ms > 0 AND status NOT IN ('banned','cooldown')`
	case "raw":
		query += ` AND tun_rtt_ms <= 0 AND in_pool=0 AND status='candidate'`
	default:
		query += ` AND status=?`
		args = append(args, statusFilter)
	}
	if transportFilter != "" && transportFilter != "all" {
		query += ` AND transport=?`
		args = append(args, transportFilter)
	}
	query += ` ORDER BY pinned DESC, in_pool DESC, CASE status WHEN 'active' THEN 0 WHEN 'standby' THEN 1 WHEN 'candidate' THEN 2 WHEN 'cooldown' THEN 3 ELSE 4 END ASC, CASE WHEN tun_rtt_ms > 0 THEN 0 ELSE 1 END ASC, tun_rtt_ms ASC, score DESC, id ASC`
	if limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Endpoint
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (s *Store) ListAllEndpoints() ([]Endpoint, error) {
	return s.ListEndpoints("all", "all", 0)
}

func (s *Store) ListPoolEndpoints() ([]Endpoint, error) {
	return s.ListEndpoints("in_pool", "all", 0)
}

func (s *Store) ListCooldownEndpoints() ([]Endpoint, error) {
	query := `SELECT ` + endpointSelectCols + ` FROM endpoints WHERE status='cooldown' ORDER BY cooldown_until ASC, id ASC`
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Endpoint
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (s *Store) ClearRegularPoolFlags() error {
	_, err := s.db.Exec(`UPDATE endpoints SET in_pool=0, pool_role='' WHERE pool_role='pool'`)
	return err
}

func (s *Store) SetEndpointPoolState(id int64, inPool bool, role string) error {
	_, err := s.db.Exec(`UPDATE endpoints SET in_pool=?, pool_role=? WHERE id=?`, boolToInt(inPool), role, id)
	return err
}

func (s *Store) ClearOtherActiveStatus(keepID int64) error {
	_, err := s.db.Exec(`UPDATE endpoints SET status='candidate' WHERE status='active' AND id != ?`, keepID)
	return err
}

// ClearStaleSlotStatuses resets expired active/standby DB status markers that no longer
// correspond to any live WARP tunnel slot.
func (s *Store) ClearStaleSlotStatuses(activeID int64, poolStandbyIDs []int64) error {
	keep := make(map[int64]bool)
	if activeID > 0 {
		keep[activeID] = true
	}
	for _, id := range poolStandbyIDs {
		if id > 0 {
			keep[id] = true
		}
	}
	rows, err := s.db.Query(`SELECT id, status FROM endpoints WHERE status IN ('active','standby')`)
	if err != nil {
		return err
	}
	var resetIDs []int64
	for rows.Next() {
		var id int64
		var st string
		if rows.Scan(&id, &st) == nil && !keep[id] {
			resetIDs = append(resetIDs, id)
		}
	}
	_ = rows.Close()
	for _, id := range resetIDs {
		_, _ = s.db.Exec(`UPDATE endpoints SET status='candidate' WHERE id=?`, id)
	}
	if activeID > 0 {
		_, _ = s.db.Exec(`UPDATE endpoints SET status='active' WHERE id=? AND status NOT IN ('banned','cooldown')`, activeID)
	}
	for _, id := range poolStandbyIDs {
		if id > 0 && id != activeID {
			_, _ = s.db.Exec(`UPDATE endpoints SET status='standby' WHERE id=? AND status NOT IN ('banned','cooldown','active')`, id)
		}
	}
	return nil
}

// PruneStaleEndpoints deletes excess unverified raw candidate rows beyond maxKeepPerGroup
// per (transport, ip_version), keeping all verified, in-pool, cooldown, banned, and pinned endpoints.
func (s *Store) PruneStaleEndpoints(maxKeepPerGroup int) (int64, error) {
	if maxKeepPerGroup <= 0 {
		maxKeepPerGroup = 400
	}
	res, err := s.db.Exec(`
		DELETE FROM endpoints
		WHERE in_pool = 0
		  AND pinned = 0
		  AND status = 'candidate'
		  AND tun_rtt_ms <= 0
		  AND rtt_ms <= 0
		  AND id NOT IN (
			SELECT id FROM (
				SELECT id,
				       ROW_NUMBER() OVER (PARTITION BY transport, ip_version ORDER BY source_id ASC, id ASC) AS rn
				FROM endpoints
				WHERE in_pool = 0 AND pinned = 0 AND status = 'candidate' AND tun_rtt_ms <= 0 AND rtt_ms <= 0
			) WHERE rn <= ?
		  )
	`, maxKeepPerGroup)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) FindEndpointByIP(ip string) ([]Endpoint, error) {
	rows, err := s.db.Query(`SELECT `+endpointSelectCols+` FROM endpoints WHERE ip=? ORDER BY port ASC, transport ASC`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Endpoint
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (s *Store) GetEndpoint(id int64) (*Endpoint, error) {
	row := s.db.QueryRow(`SELECT `+endpointSelectCols+` FROM endpoints WHERE id=?`, id)
	ep, err := scanEndpoint(row)
	if err != nil {
		return nil, err
	}
	return &ep, nil
}

func (s *Store) DeleteEndpoint(id int64) error {
	_, err := s.db.Exec(`DELETE FROM endpoints WHERE id=?`, id)
	return err
}

func (s *Store) SetEndpointStatus(id int64, status string, pinned *bool) error {
	clearPool := status == "banned" || status == "cooldown"
	if pinned != nil {
		if clearPool {
			_, err := s.db.Exec(`UPDATE endpoints SET status=?, pinned=?, in_pool=0, pool_role='' WHERE id=?`, status, boolToInt(*pinned), id)
			return err
		}
		_, err := s.db.Exec(`UPDATE endpoints SET status=?, pinned=? WHERE id=?`, status, boolToInt(*pinned), id)
		return err
	}
	if clearPool {
		_, err := s.db.Exec(`UPDATE endpoints SET status=?, in_pool=0, pool_role='' WHERE id=?`, status, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE endpoints SET status=? WHERE id=?`, status, id)
	return err
}

func (s *Store) RecordEndpointHistory(epID int64, rtt, loss, speed, score float64) error {
	now := NowUnix()
	if _, err := s.db.Exec(
		`INSERT INTO endpoint_history(endpoint_id, rtt_ms, loss_pct, speed_mbps, score, recorded_at) VALUES(?, ?, ?, ?, ?, ?)`,
		epID, rtt, loss, speed, score, now,
	); err != nil {
		return err
	}
	// Prune records older than 48h
	cutoff := now - 48*3600
	_, _ = s.db.Exec(`DELETE FROM endpoint_history WHERE recorded_at < ?`, cutoff)
	return nil
}

func (s *Store) ListEndpointHistory(epID int64, limit int) ([]EndpointHistory, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(
		`SELECT id, endpoint_id, rtt_ms, loss_pct, speed_mbps, score, recorded_at FROM endpoint_history WHERE endpoint_id=? ORDER BY recorded_at DESC LIMIT ?`,
		epID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EndpointHistory
	for rows.Next() {
		var h EndpointHistory
		if err := rows.Scan(&h.ID, &h.EndpointID, &h.RTTMs, &h.LossPct, &h.SpeedMbps, &h.Score, &h.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// --- Outbounds ---

func (s *Store) ListOutbounds() ([]Outbound, error) {
	rows, err := s.db.Query(`SELECT id, tag, name, protocol, enabled, detour_warp, config_json, raw_uri, last_rtt_ms, last_exit_ip, last_exit_country, last_tested_at, last_error, sub_group, created_at FROM outbounds ORDER BY CASE WHEN tag='warp-direct' THEN 0 ELSE 1 END, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Outbound
	for rows.Next() {
		var o Outbound
		var en, dw int
		if err := rows.Scan(&o.ID, &o.Tag, &o.Name, &o.Protocol, &en, &dw, &o.ConfigJSON, &o.RawURI, &o.LastRTTMs, &o.LastExitIP, &o.LastExitCountry, &o.LastTestedAt, &o.LastError, &o.SubGroup, &o.CreatedAt); err != nil {
			return nil, err
		}
		o.Enabled = en == 1
		o.DetourWarp = dw == 1
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) GetOutbound(id int64) (*Outbound, error) {
	row := s.db.QueryRow(`SELECT id, tag, name, protocol, enabled, detour_warp, config_json, raw_uri, last_rtt_ms, last_exit_ip, last_exit_country, last_tested_at, last_error, sub_group, created_at FROM outbounds WHERE id=?`, id)
	var o Outbound
	var en, dw int
	if err := row.Scan(&o.ID, &o.Tag, &o.Name, &o.Protocol, &en, &dw, &o.ConfigJSON, &o.RawURI, &o.LastRTTMs, &o.LastExitIP, &o.LastExitCountry, &o.LastTestedAt, &o.LastError, &o.SubGroup, &o.CreatedAt); err != nil {
		return nil, err
	}
	o.Enabled = en == 1
	o.DetourWarp = dw == 1
	return &o, nil
}

func (s *Store) CreateOutbound(o *Outbound) error {
	if o.CreatedAt == 0 {
		o.CreatedAt = NowUnix()
	}
	if o.ConfigJSON == "" {
		o.ConfigJSON = "{}"
	}
	res, err := s.db.Exec(
		`INSERT INTO outbounds(tag, name, protocol, enabled, detour_warp, config_json, raw_uri, sub_group, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.Tag, o.Name, o.Protocol, boolToInt(o.Enabled), boolToInt(o.DetourWarp), o.ConfigJSON, o.RawURI, o.SubGroup, o.CreatedAt,
	)
	if err != nil {
		return err
	}
	o.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateOutbound(o *Outbound) error {
	_, err := s.db.Exec(
		`UPDATE outbounds SET tag=?, name=?, protocol=?, enabled=?, detour_warp=?, config_json=?, raw_uri=?, sub_group=? WHERE id=?`,
		o.Tag, o.Name, o.Protocol, boolToInt(o.Enabled), boolToInt(o.DetourWarp), o.ConfigJSON, o.RawURI, o.SubGroup, o.ID,
	)
	return err
}

func (s *Store) UpdateOutboundTestResult(id int64, rtt float64, exitIP, country, errMsg string) error {
	_, err := s.db.Exec(
		`UPDATE outbounds SET last_rtt_ms=?, last_exit_ip=?, last_exit_country=?, last_tested_at=?, last_error=? WHERE id=?`,
		rtt, exitIP, country, NowUnix(), errMsg, id,
	)
	return err
}

func (s *Store) DeleteOutbound(id int64) error {
	_, err := s.db.Exec(`DELETE FROM outbounds WHERE id=? AND tag != 'warp-direct'`, id)
	return err
}

// --- Outbound Groups ---

func (s *Store) ListOutboundGroups() ([]OutboundGroup, error) {
	rows, err := s.db.Query(`SELECT id, tag, name, type, member_tags_json, default_tag, test_url, interval_sec, created_at FROM outbound_groups ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboundGroup
	for rows.Next() {
		var g OutboundGroup
		if err := rows.Scan(&g.ID, &g.Tag, &g.Name, &g.Type, &g.MemberTagsJSON, &g.DefaultTag, &g.TestURL, &g.IntervalSec, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) CreateOutboundGroup(g *OutboundGroup) error {
	if g.CreatedAt == 0 {
		g.CreatedAt = NowUnix()
	}
	if g.MemberTagsJSON == "" {
		g.MemberTagsJSON = "[]"
	}
	if g.TestURL == "" {
		g.TestURL = "https://www.gstatic.com/generate_204"
	}
	if g.IntervalSec <= 0 {
		g.IntervalSec = 300
	}
	res, err := s.db.Exec(
		`INSERT INTO outbound_groups(tag, name, type, member_tags_json, default_tag, test_url, interval_sec, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		g.Tag, g.Name, g.Type, g.MemberTagsJSON, g.DefaultTag, g.TestURL, g.IntervalSec, g.CreatedAt,
	)
	if err != nil {
		return err
	}
	g.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateOutboundGroup(g *OutboundGroup) error {
	_, err := s.db.Exec(
		`UPDATE outbound_groups SET tag=?, name=?, type=?, member_tags_json=?, default_tag=?, test_url=?, interval_sec=? WHERE id=?`,
		g.Tag, g.Name, g.Type, g.MemberTagsJSON, g.DefaultTag, g.TestURL, g.IntervalSec, g.ID,
	)
	return err
}

func (s *Store) DeleteOutboundGroup(id int64) error {
	_, err := s.db.Exec(`DELETE FROM outbound_groups WHERE id=?`, id)
	return err
}

// --- Inbounds ---

func (s *Store) ListInbounds() ([]Inbound, error) {
	rows, err := s.db.Query(`SELECT id, tag, name, protocol, listen, port, external_host, external_port, enabled, target_outbound_tag, config_json, users_json, traffic_up, traffic_down, created_at FROM inbounds ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		var in Inbound
		var en int
		if err := rows.Scan(&in.ID, &in.Tag, &in.Name, &in.Protocol, &in.Listen, &in.Port, &in.ExternalHost, &in.ExternalPort, &en, &in.TargetOutboundTag, &in.ConfigJSON, &in.UsersJSON, &in.TrafficUp, &in.TrafficDown, &in.CreatedAt); err != nil {
			return nil, err
		}
		in.Enabled = en == 1
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *Store) GetInbound(id int64) (*Inbound, error) {
	row := s.db.QueryRow(`SELECT id, tag, name, protocol, listen, port, external_host, external_port, enabled, target_outbound_tag, config_json, users_json, traffic_up, traffic_down, created_at FROM inbounds WHERE id=?`, id)
	var in Inbound
	var en int
	if err := row.Scan(&in.ID, &in.Tag, &in.Name, &in.Protocol, &in.Listen, &in.Port, &in.ExternalHost, &in.ExternalPort, &en, &in.TargetOutboundTag, &in.ConfigJSON, &in.UsersJSON, &in.TrafficUp, &in.TrafficDown, &in.CreatedAt); err != nil {
		return nil, err
	}
	in.Enabled = en == 1
	return &in, nil
}

func (s *Store) CreateInbound(in *Inbound) error {
	if in.CreatedAt == 0 {
		in.CreatedAt = NowUnix()
	}
	if in.Listen == "" {
		in.Listen = "0.0.0.0"
	}
	if in.ConfigJSON == "" {
		in.ConfigJSON = "{}"
	}
	if in.UsersJSON == "" {
		in.UsersJSON = "[]"
	}
	if in.TargetOutboundTag == "" {
		in.TargetOutboundTag = "warp-transport"
	}
	res, err := s.db.Exec(
		`INSERT INTO inbounds(tag, name, protocol, listen, port, external_host, external_port, enabled, target_outbound_tag, config_json, users_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Tag, in.Name, in.Protocol, in.Listen, in.Port, in.ExternalHost, in.ExternalPort, boolToInt(in.Enabled), in.TargetOutboundTag, in.ConfigJSON, in.UsersJSON, in.CreatedAt,
	)
	if err != nil {
		return err
	}
	in.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateInbound(in *Inbound) error {
	_, err := s.db.Exec(
		`UPDATE inbounds SET tag=?, name=?, protocol=?, listen=?, port=?, external_host=?, external_port=?, enabled=?, target_outbound_tag=?, config_json=?, users_json=? WHERE id=?`,
		in.Tag, in.Name, in.Protocol, in.Listen, in.Port, in.ExternalHost, in.ExternalPort, boolToInt(in.Enabled), in.TargetOutboundTag, in.ConfigJSON, in.UsersJSON, in.ID,
	)
	return err
}

func (s *Store) DeleteInbound(id int64) error {
	_, err := s.db.Exec(`DELETE FROM inbounds WHERE id=?`, id)
	return err
}

// --- Switch Events ---

func (s *Store) RecordSwitchEvent(fromEP, toEP, reason string) error {
	_, err := s.db.Exec(
		`INSERT INTO switch_events(from_endpoint, to_endpoint, reason, created_at) VALUES(?, ?, ?, ?)`,
		fromEP, toEP, reason, NowUnix(),
	)
	return err
}

func (s *Store) ListSwitchEvents(limit int) ([]SwitchEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, from_endpoint, to_endpoint, reason, created_at FROM switch_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SwitchEvent
	for rows.Next() {
		var ev SwitchEvent
		if err := rows.Scan(&ev.ID, &ev.FromEndpoint, &ev.ToEndpoint, &ev.Reason, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
