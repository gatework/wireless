# 无线运维模块工程审查

本次审查按三类后果排序。第一类会导致误处置或丢失执行结论。第二类会把缺测当成正常、把不同时间或不同身份的证据拼在一起。第三类影响规模、维护成本及持续交付。下表记录本轮实际改动及可重复的验证入口。新增运维能力另见[功能路线图](operations-roadmap.md)。

## P0　范围、身份与执行结果

| 风险 | 实现与不变量 | 回归验证 |
| --- | --- | --- |
| 按清单重新取设备会把已经排除的提示符别名带回计划 | `internal/cli/app.go` 保存授权后的选择，`internal/workflow.SelectStations` 只与最终证据范围取交集。空选择与未配置清单语义不同 | `TestChangeDoesNotReintroduceExcludedControllers`、`TestChangeFixedSnapshotScope` |
| 只查到一部分 AC，或者同一终端出现在不同 AC 时，命中数量不能证明身份 | `Index.Resolve` 标明歧义，`StationScope.Resolve` 单独验证终端表和两种认证表。历史冲突和黑名单仅作提示。完整 MAC 预封堵与确认在线后踢线分开 | `TestStationScopeRejectsMultipleControllers`、`TestStationScope_Resolve`、`TestChangeTypedBlockWithNoCache`、`TestBlockedOnlyIsAHint` |
| 计划生成后清单或授权变化，或执行后回执、输出中断 | `Config.CheckStationScope` 复查计划环境、成员和授权。执行索引写入最终状态，已下发且结论不明时保留退出码 4。复核不重新下发 | `TestReviewedStationStepsAreBound`、`TestLive_stationAttemptIndex` |
| 同一计划并发提交，或踢线成功后终端重新关联 | `issueReview` 与 `claimStation` 对相同摘要加锁，授权只能消费一次。缺记录不下发，成功后重放只读复查。动态目标在线重取，按设备授权 | `TestStationClaimConcurrentAndReissued`、`TestLive_stationMissingClaim`、`TestStationNetdiscoRechecksWithoutCache` |
| 受管空授权范围回退到环境全集 | 明确区分无过滤和空集合，按设备限制授权时不输出全局作业与轨迹日期 | `TestLive_noAuthorizedControllers` |
| 会话打开后撤销受管权限，预读通过后仍能继续修改或保存 | 下发各命令前和实际保存前重新判定授权，保留驱动预检。已交给设备的命令无法撤回 | `TestStationRevocationDuringSession` |
| 命令中断后其他人完成同一变更，或遗失原执行回读 | 复核同时验证命令确认、前后记录和回读指纹。实际设备达到期望状态不足以证明原执行成功。保存缺失单独报告 | `TestStationVerificationRequiresExecutionEvidence`、`TestStationReplayWithLostReadback`、`TestStationFailedSaveRendering` |
| 读取目标文件的前缀会把被截断的批次误当成完整输入 | 文件超 1 MiB 即拒绝，输入和展开后不同 MAC 均限制为 500。整批解析通过才生成计划 | `TestReadTargets`、`TestStationScope_ExpansionLimit` |

## P1　采集、回放与诊断

| 风险 | 修正 | 回归验证 |
| --- | --- | --- |
| 采样和全量巡检由不同调度任务触发，可能同时改写选择范围、输出与轨迹日志 | `roundGate` 覆盖整轮并支持取消等待。日志通过 netops/v2/store/disk 加锁追加，逐行检查取消与损坏记录 | `TestRoundGate`、`TestConcurrentAppend`、`TestJournalStream` |
| 部分控制器失败、环境库发布失败或事件投递失败被当成采集成功 | 采集按请求数核对，按作业保留存储错误，汇总历史和事件失败数。终端采样与全量采集各有时限 | `TestLive_watchPartialAndRecovery`、`TestLive_watchPublicationFailure`、`TestWatchRetainsDeliveryFailures`、`TestWatchRecoversAfterSweepTimeout` |
| 非正常退出导致下一次追加破坏位置日志 | 单日写入失败时回退本次追加，重启仅舍弃有界且未换行的末尾。已有完整行损坏时报错 | `TestRestartAfterInterruptedWrite`、`TestOversizeRecordDoesNotPoisonDay` |
| 异常配置与混杂回显被当作黑名单缺项，配置凭据混入结果 | 加强回读边界和配置块校验，解析出的认证事实排除敏感字段 | `TestReadbackRejectsAmbiguousReplies`、`TestMalformedConfigurationCannotProveAbsence`、`TestCredentialsOmittedFromDecodedFacts` |
| 最新一次终端采样遮蔽上一次全量巡检，完整 MAC 点查遗漏全表 | `observations.Current` 按设备键和维度选取最新尝试。`stationRead.inspect` 识别点查及全表。回放不以早期成功覆盖后续失败 | `TestCurrentMergesOnlyMatchingIdentities`、`TestCurrentDoesNotHideFailedAttempts`、`TestLive_historyOnlyTrend` |
| 两次采集只差 1 微秒时，早期成功覆盖后续超时，公开导出也可能漏掉最新站点 | 以环境库的 UTC 时间精确排序，保留亚毫秒差异。时间相同且公开清单来源不唯一时仅保留设备身份 | `TestCurrentOrdersSubmillisecondFailures`、`TestReplayPinsAssociationAndInventory`、`TestHistoryPinsSelectedMembersInExactTimeOrder` |
| 强制采集的新旧回显身份不一致，失败尝试可能替换已保存的成功记录 | 通过 SDK 的 RequireIdentity 绑定强制采集和实时查询。单次回执只描述当次尝试。缺少有效身份、时间或摘要的记录不能作为新证据 | `TestCollectionDescribesThisAttempt`、`TestCollectBoundedReuse`、`TestRefreshForwardsNetOpsEvidence` |
| 命令拒绝、分页、截断、冲突计数或日期缺乏时区会制造错误结论 | H3C 的 reply、表计数与配置作用域统一处理不完整回显，时间优先使用同设备配置。缺测的射频与实测 0% 分开 | `TestObservationEvidence`、`TestTableCompleteness`、`TestCaptureTime`、`TestMeasurements` |
| 设备返回的 AP 名触发只读策略，导致整批后续查询被拒绝 | 在组装层复用驱动的只读判断。跳过被拒的射频命令，保留已知终端与独立漫游记录，负载标为未知 | `TestStationSessionReads`、`TestControllerReadCommands` |
| 重复同一 MAC 的记录被当成两台终端，部分终端表被用于推定网段 | 只计算两个不同单播地址之间的争用，仅在终端表完整时估计常用网段 | `TestAnalyzeRequiresDistinctPeersAndCompleteCoverage` |
| 同 MAC 多条会话、同 SSID 多模板、IP 重用可能误关联 | 优先关联 BSSID，认证上下文不能唯一确定时不选第一条。按冲突表自身的观测时间计算窗口。规则逐 AC 判断轨迹是否可用 | `TestJoinUsesServingBSSAndUniqueSession`、`TestIPv4ReuseIsNotProofOfConflict`、`TestHistoryCoveragePerController` |
| 已排除的控制器仍可能出现在轨迹，或两次有效采样中间已经离线 | 按最终 AC 范围过滤日志，隐藏的中间位置不能产生推断事件。趋势不跨窗口、明显时断、离线或同批身份冲突连线 | `TestTracksAreScoped`、`TestMissingAssociationBreaksContinuity`、`TestBatchCapacityAndMobilityGaps` |

### 诊断和巡检如何采信证据

各项判定先按控制器和采集维度限定范围。终端与认证表各有自己的采集时间。查询允许返回尚未匹配的事实，推断授权、计算负载和确认恢复另需满足以下条件。

| 输入 | 结果及机器字段 | 合成回归用例 |
| --- | --- | --- |
| H3C 终端、认证记录的地址 | `ipv4_state`、`ipv6_state` 区分 `present`、`absent`、`unknown`、`invalid`。同族未指定地址如 `0.0.0.0` 表示明确无地址。设备未报告字段时为未知，错族、损坏或重复字段记录问题码与原始行号。链路本地 IPv6 附带设备作用域时记录 `scoped`，不导出地址和作用域。仅明确无 IPv4 且超过宽限期才能推断未获地址 | `TestAddressEvidence`、`TestUncertainFactsCannotResolveFindings` |
| 同一 MAC 存在多个身份 | `sessions` 保留本控制器候选会话。`session_status` 的 `unique` 表示唯一相符的授权，其他状态包括 `absent`、`conflict`、`ambiguous` 和 `unverified`。已知账号、地址、认证类型、SSID、AP、BSSID、射频互相矛盾时排除该候选。认证 VLAN 可以与当前 VLAN 不同。带独立时间的两表相差超过 30 分钟时停止推断；保存的关联还要求两份独立回执 | `TestAuthorizationSeparatesConflictingEvidence`、`TestAuthorizationRequiresOneMatchingSession` |
| AP 换号或重名 | 回显中的终端记录仍可查阅。`ap_conflict` 标明关联冲突，不能用新 AP 的组、射频读数和旧终端流量计算同一设备的负载。导出的通用绑定没有 AP ID，冲突时省略 AP 和射频编号 | `TestReplacedAPDoesNotInheritLoad`、`TestProjectionSeparatesAPReplacementAndBadAddresses` |
| 诊断的信道利用率 | `signal.channel_usage_status` 为 `missing`、`down` 或 `unknown` 时，`channel_usage_percent` 为 JSON 的 `null`。只有 `measured` 才有百分比数值，含 0 和 100 | `TestChannelUsageJSON` |
| 跨控制器重复 MAC | `fleet_clients` 单独约束跨 AC 规则。已采集批次要求每台选中 AC 的终端表完整、身份唯一且有本次回执，缺证跳过该规则，其他 AC 的本地规则继续评估。按设备键排序后仅首台展示合并发现，附各方来源和观测编号。每台参与设备单独保存带本机回执的失败对象。后续缺少对象级通过证据时保持不可比较 | `TestDuplicateMACRequiresComparableFleet`、`TestCollectedHealthPublishesExactRuleOutcomes` |

漫游回放复用当前查询已经选定的控制器和设备键。时间线和轨迹分析共用历史成员身份、命令回执、摘要与采样时间校验。完整空表会打断该控制器上的关联，失败采样会阻止跨越缺口推断移动，复用记录不算新观测。只有窗口中没有终端采样记录时才回退本地位置日志，并核对主机与设备键。旧设备键或超出选择范围的记录不能成为漫游路径。固定快照不混用本地历史。可通过 `TestTimelineContinuity`、`TestMobilityHistoryPrecedence`、`TestTracksAreScoped` 和 `TestRun_roamTimeline` 回归。

使用合成回显和模拟会话验证以上约束。在已装配工作区中使用对应的 `go.work`。单仓验收时用 `GOWORK=off` 单独验证已固定的依赖。

```sh
go test -mod=readonly . ./vendors/h3c ./diagnose ./health ./trend ./adapter/associations ./observation ./operator
go test -mod=readonly -run '^Test(TimelineContinuity|MobilityHistoryPrecedence|TracksAreScoped|Run_roamTimeline)$' ./internal/workflow ./internal/cli
go test -mod=readonly -tags scripted -run '^Test(CollectedHealthPublishesExactRuleOutcomes|LiveQueryCoverage)$' ./internal/cli
```

## P2　组织、性能与交付

- 根包的 `snapshotJoins` 在建索引时建立冲突行号、BSS 与模板索引。冲突记录按原采集顺序合并。巡检复用按控制器的终端视图，避免每个规则反复遍历全网。
- `internal/workflow` 保留采集、处置和趋势用例，依赖最小读取接口。`adapter/observations` 使用 NetOps 版本化视图选取批次，再由 SDK 验证回显。`trend` 不依赖文件、数据库、连接器和厂商包。依赖方向由 `architecture.yaml` 检查。
- 设置校验和加载共用默认值、模型覆盖与范围校验。未知字段和非法值在触发设备会话前失败。对证据完整的查询，零匹配仍返回退出码 0，集合字段使用空数组。回执缺失、部分采集或读取失败返回 1。脚本先读取 JSON 文档的 `status`，区分 `partial` 和 `failed`，再处理 `result`。参考 `TestLiveQueryCoverage`。
- `make scripted` 运行带标签的命令入口、bootstrap 和 CLI 测试包，覆盖健康规则持久化及模拟设备对话。独立门禁由 `make check` 关闭工作区解析。联调和独立构建使用同一套 SDK 适配代码。

### 基准与限制

以下数值为历史版本的本地基线。重新验证当前工作树时，应记录模块版本、平台、样本规模和具体命令。

在 Go 1.27.5 上对建索引和全局巡检做合成对照，基线取当时的 Git HEAD，使用单核、每轮 300 ms、各 6 轮交替运行。4 台 AC、每台 500 个终端和 2,000 条冲突时，每次分配约从 41.39 MiB 降至 12.45 MiB，分配次数从 17.74 万降至 8.84 万。1 台 AC、10 个终端、无冲突时，分配量从约 90 KiB 降至 72 KiB，但分配次数从 876 增至 888。共享机器上的耗时波动较大，不能据此推导生产时延。

```sh
GOWORK=off go test -run '^$' -bench '^BenchmarkFleet$' -benchmem -cpu=1 -benchtime=300ms -count=6 ./health
```

在 macOS ARM64、Go 1.27.5 单核运行 `make stability` 中的基准。4 台 AC 各 500 个终端，每两分钟一批，48 小时共 288 万条终端观测。复用评分逻辑并减少临时对象后，趋势聚合每次累计分配由约 1.70 GiB 降至 30.26 MiB。单日 144 万条稳定关联的位置流分析累计分配约 0.97 MiB。乱序重读和频繁切换会增加开销。以上均为内存输入的累计分配量，不代表整条命令的常驻内存或数据库读写成本。

`BenchmarkSQLiteTrend48h` 使用两台 AC 各 25 个终端的合成数据，每两分钟采样，每半小时增加 AP 采集。1,440 批共 72,000 条终端观测，SQLite 库约 19 MiB。Go 1.27.5、macOS ARM64 单核三次回放平均约 1.99 秒，测试进程峰值常驻内存约 27 MiB。计时覆盖成员校验、H3C 解码、趋势计算与结果核对，建库只计入进程内存峰值。结果仅作同负载回归参考。

`TestSQLiteTrendDuringPublication` 验证读库期间并发提交的批次只在下次回放可见。`TestSQLiteTrendDiscardsReplayOnBodyMismatch` 和 `TestSQLiteTrendCancellationAndRecovery` 验证损坏或取消时不会发布半份结果。`TestHistoryLimitsCallbacksToOverlappingAcquisitions` 验证窗口外的批次不会影响选择范围。

`TestWatchTwoDays` 用虚拟时间验证 1,441 个采样时点和 7 次全量调度，`TestWatchSIGTERM` 用真实子进程验证停机。现场仍需验证不同固件、连续采集期间的读库一致性及资源峰值。缺测、低采样率或采集策略改变时，先检查样本数量和实际时间跨度，再解释趋势。验收和回退步骤见[上线说明](production.md)。
