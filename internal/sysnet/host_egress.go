package sysnet

const (
	HostEgressMark     = 0x51888 // 333960 decimal
	HostEgressGID      = 51888
	HostEgressTable    = 51888
	HostEgressIface    = "warp0"
	HostEgressIPv4CIDR = "172.19.0.1/30"
	HostEgressIPv6CIDR = "fdfe:dcba:9876::1/126"
)

type KernelWGStatus struct {
	Supported        bool   `json:"supported"`
	ModuleAvailable  bool   `json:"module_available"`
	ModuleLoaded     bool   `json:"module_loaded"`
	WGToolInstalled  bool   `json:"wg_tool_installed"`
	KernelVersion    string `json:"kernel_version"`
	DistroID         string `json:"distro_id"`
	DistroVersion    string `json:"distro_version"`
	CanAutoRepair    bool   `json:"can_auto_repair"`
	Repairing        bool   `json:"repairing"`
	LastRepairAt     int64  `json:"last_repair_at"`
	LastRepairOK     bool   `json:"last_repair_ok"`
	LastRepairDetail string `json:"last_repair_detail"`
}

type KernelWGConfig struct {
	PrivateKey    string
	PeerPublicKey string
	EndpointIP    string
	EndpointPort  int
	AddressV4     string
	AddressV6     string
	MTU           int
	EgressMode    string // dual | ipv4 | ipv6
}
