package cli

const (
	msgStationNoClaim          = "未找到有效的一次性执行授权，未下发任何命令。请重新规划并确认新摘要。\n"
	msgStationOriginal         = "原执行 ID %s，本次未下发变更命令。\n"
	msgStationUnconfirmed      = "待复核"
	msgStationSpent            = "原执行 %s 失败，本次未下发。请核查失败原因后重新规划。\n"
	msgStationReadOnly         = "此计划已经执行过，本次仅做只读核验。原执行 ID 为 %s。如需再次下发，请重新规划。\n"
	msgStationPending          = "此计划已被使用，原执行 %s 未确认成功。请先核查原执行记录，本次未下发。\n"
	msgStationAmbiguous        = "%q 的身份记录相互矛盾或跨控制器重复，候选为 %s。请缩小控制器范围或给出完整 MAC。\n"
	msgStationIdentityMismatch = "控制器 %s 的采集身份与清单不符，无法规划变更。请核对设备身份并重新采集。\n"
	msgStationMissing          = "%q 在控制器 %s 上缺少完整终端或认证证据，候选为 %s。请补采或缩小范围。\n"
	msgStationUnknown          = "控制器 %s 的在线状态未知，未追加踢线操作。\n"
	msgStationLiveIncomplete   = "实时采集不完整，无法规划变更。\n"
	msgStationNotSelected      = "所选范围没有可处置的控制器。\n"
	msgStationTooMany          = "解析后的终端数量超过 %d 台"
	msgStationFileTooLarge     = "目标文件超过 1 MiB"
	msgStationNoCandidate      = "无"
	msgStationHints            = "（%s 仅在历史记录或黑名单中出现，未自动纳入）"
	msgStationIndexFailure     = "执行 %s 的最终状态未能写入环境索引，请查阅执行记录。\n"
)
