package cli

const (
	msgInspectNo           = "否"
	msgInspectAuto         = "自动"
	msgInspectConfiguredAP = "AP 配置声明"
	msgInspectServices     = "无线服务模板"
	msgInspectDeployment   = "AP 配置与运行对账"
	msgInspectRadioCheck   = "射频配置与实测对账"
	msgInspectService      = "无线服务与广播对账"
	msgInspectDiagnosis    = "终端诊断"
	msgInspectPending      = "待核实"
	msgInspectUnconfirmed  = "无法确认唯一关联，保留候选，不推断故障原因。\n"
	msgInspectSessions     = "核对认证会话  %s\n"
	msgInspectDiagnose     = "继续诊断  %s\n"
)

var (
	headInspectConfiguredAP = []string{"AP 键", "单独声明", "组键", "本地射频编号", "证据缺口"}
	headInspectServices     = []string{"模板键", "启用", "VLAN", "接入方式", "认证配置", "认证服务器数"}
	headInspectDeployment   = []string{"AP 键", "配置登记", "运行表可见", "覆盖情况", "CAPWAP", "分组", "型号"}
	headInspectRadioCheck   = []string{"射频", "检查项", "配置", "观测", "配置来源", "核对结果"}
	headInspectService      = []string{"BSSID", "检查项", "配置", "观测", "配置来源", "核对结果"}
	headInspectDiagnosis    = []string{"设备键", "AP 键", "射频", "MAC", "IPv4", "IPv6", "已确认唯一", "认证"}
	headInspectSymptoms     = []string{"环节", "级别", "诊断项", "依据"}

	inspectSettings = map[string]string{
		"radio.enabled": "管理启用", "radio.channel": "信道", "radio.bandwidth": "带宽 MHz",
		"service.enabled": "服务启用", "service.ssid": "SSID", "service.vlan": "VLAN", "service.akm": "密钥管理", "service.user_auth": "用户认证",
	}
	inspectVerdicts = map[string]string{
		"both": "两表均有", "configuration_only": "仅配置", "runtime_only": "仅运行表",
		"configured": "已配置", "unknown": "待核实", "match": "一致", "mismatch": "不一致", "not_applicable": "不适用",
	}
	inspectCheckReasons = map[string]string{
		"automatic": "自动选择", "not_declared": "未声明", "radar_avoidance": "雷达避让", "template_state_unverified": "模板状态未核实",
		"radio_not_observed": "未观测到目标射频", "ap_not_found": "未找到对应 AP", "ap_not_observed": "未观测到目标 AP",
		"station_unobserved": "当前批次未观测到目标终端", "association_unconfirmed": "终端关联未核实", "ambiguous_session": "存在多条认证候选",
		"ap_not_running": "AP 未运行", "radio_state_unverified": "射频运行状态未核实", "admin_state_unverified": "管理状态未核实",
		"configuration_only": "仅配置中存在", "runtime_only": "仅运行表中存在", "configuration_missing": "缺少可用配置",
		"measurement_unverified": "测量值未核实", "channel_mode_unverified": "信道选择方式未核实", "bss_not_observed": "未观测到目标 BSSID",
		"ap_group_unverified": "AP 组未核实", "ap_model_unverified": "AP 型号未核实", "missing_radio_policy": "未找到射频配置",
		"auth_server_unverified": "认证服务器未核实", "auth_domain_unverified": "认证域未核实", "auth_scheme_unverified": "认证方案未核实",
		"template_unverified": "服务模板未核实", "access_unverified": "接入方式未核实", "portal_endpoint_unverified": "门户地址未核实",
		"ipv4_unavailable": "缺少 IPv4 观测", "radio_unavailable": "缺少射频观测", "additional_evidence_unavailable": "缺少佐证",
		"incomplete_configuration": "配置表不完整", "incomplete_bss": "BSS 表不完整", "ssid_unverified": "SSID 未核实", "vlan_unverified": "VLAN 未核实",
	}
	inspectSymptoms = map[string]string{
		"roam": "漫游状态", "randomized_mac": "本地管理地址", "randomized_mac_auth": "随机地址与 MAC 认证",
		"quality": "链路质量", "sticky": "疑似粘滞", "coverage_gap": "疑似覆盖不足", "policy": "漫游策略",
		"signal": "信号测量", "signal_unknown": "缺少信号测量", "legacy_phy": "旧制式接入", "band_24": "使用 2.4 GHz",
		"access": "接入方式", "shared_key": "共享密钥认证", "ambiguous_session": "多条认证会话", "unverified_session": "会话待核实",
		"no_session": "未见所需认证会话", "vlan_override": "授权 VLAN 覆盖", "vlan_mismatch": "授权 VLAN 不一致",
		"legacy_security": "旧式认证", "no_ipv4": "缺少 IPv4", "ipv4_unknown": "IPv4 待核实", "link_local": "链路本地地址",
		"duplicate_ip": "疑似地址重复", "conflicts": "地址冲突记录", "blocked": "黑名单记录", "echo_loss": "控制链路丢包",
		"ap_rebooted": "AP 近期重启", "ap_unknown": "AP 状态待核实", "evidence_partial": "证据不完整",
	}
)
