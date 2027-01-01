# Wireless 运行检查与配置发现方法论

适用于 H3C Comware 无线控制器、无线运维开发者、CLI 使用者和 MCP 助手。复核基线为 Wireless v0.27.0。操作参数见[数据字典](inspect.md)，执行边界见[MCP 指南](mcp-readiness.md)，合成请求与回包见[21 组样例](inspect-mcp.json)。

## 一、总览｜先定义工单能回答的问题

用户说“会议室无线很慢”，至少有四件事需要分开求证。目标终端当时关联了谁，AP 与射频当时是否工作，服务实际宣告了什么，控制器对这台 AP 到底配置了什么。一次查询只承担其中一个问题。终端没有连上时，关联表可能没有它，空结果不能定位失败阶段。

v0.27.0 已有控制器、AP、射频、BSS、终端、会话、诊断、巡检及历史比较等 13 项对象查询，也有固定批次回放、定向补采和受控处置。薄弱环节在查询之间。此前配置更多用于内部规则，用户很难核对模板、组与单 AP 覆盖，旧观测、单独的管理开关和截断响应还会影响诊断。本轮复用现有采集、缓存、回执和权限，增加 5 项离线查询，保留既有命令和人工处置路径。

### 借鉴公开实践，明确本地能证明什么

| 来源 | 采用的方法 | 本项目的限制 |
|---|---|---|
| [Cisco Catalyst Center 客户端时间线](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center-assurance/3-3-x/cisco-catalyst-assurance-user-guide-3-3-x/b_cisco_catalyst_assurance_3_2_x_ug_chapter_0111/t_monitor_and_troubleshoot_the_health_of_a_client.html) | 先固定时间与客户端，沿接入、连接事件及遥测状态排查 | 当前是离散观测。没有连续关联事件时，不能推算精确中断时长 |
| [Mist 无线 SLE](https://www.juniper.net/documentation/us/en/software/mist/mist-aiops/shared-content/topics/topic-map/wireless-sle.html) | 把连接成功、接入耗时、覆盖和漫游拆开，各自定义分母与失败原因 | 只看到在线终端，缺少全部尝试和阶段事件，暂不输出接入成功率 |
| [Aruba Central 本地覆盖](https://help.centralon-prem.arubanetworks.com/2.5.2/documentation/online_help/content/nms-on-prem/groups/manage_overrides.htm) 与 [RFC 8342](https://datatracker.ietf.org/doc/html/rfc8342) | 分开保存声明、按范围解析出的有效值、运行观测和来源 | 这里只还原采到的显式配置。控制器未展示的默认值及外部编排意图仍未知 |
| [Google SRE 的症状与原因](https://sre.google/sre-book/monitoring-distributed-systems/) | 分开记录用户影响、可能原因、需要补证的假设 | 频道偏差和高占用是线索。没有业务影响证据时不能直接定故障 |
| [MCP Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) 与 [工具评测实践](https://www.anthropic.com/research/writing-tools-for-agents) | 小输入、结构化响应、按工单回放验证工具选择和下一步 | 工具描述只帮助选择。每次调用仍在服务端检查权限、参数及证据 |

**结果分成三层。** 外层 `status` 表示请求与证据是否完整。中层 `checks[]` 表示单个声明与观测的关系。内层 `evidence_refs` 指向参与判断的命令观测。`ok` 可以包含 `mismatch`，`partial` 可以保留有效事实。两者都不能单独说明整机健康。

## 二、分解｜逐模块设计、实施和复核

### 工单回放补充

- 同一账号在两个终端使用，双 AC 本轮只剩一台有回执。身份判断按授权范围中的设备键逐台核对 `clients` 表，账号需精确匹配。`dot1x_sessions` 或 `mac_sessions` 只为同一终端、同一控制器、同一时段提供佐证。检查采集源、原始时间与比较窗口。批次缺员、等量替换、复用或时钟越界时保留缺口。固定回放只判断原批次。报告只给覆盖数与许可范围内的复查动作，不展示账号。见 `TestClientCoverage`、`TestResolveStationAccount`，以及套件的 `TestAccountScopeAcrossRounds`。

- 一台 AC 刚超时，为什么巡检还显示 AP 数量。用 `coverage` 读取授权清单与逐维度回执，主体为 `device_key + dimension`。比较尝试时间、原始观测时间和维度有效期。回退不刷新时效，未采和失败均不得补零。只返回地址、设备键、时间、批次和状态元数据。用 `TestCoverageClock` 与 `TestInspectBatchFailedAttempt` 重放。
- 两台主备 AC 同时报出相同 AP。用 `redundancy` 只读授权范围同批 AP 实采表，以控制器键和 AP 键定位，再在内部核对硬件身份、隧道角色、对端及时间窗口。示例只返回去标识引用。缺表、过期、单侧可见必须分别说明，不能据此判断失去保护。用 `TestRedundancyUsesOneVerifiedCollection` 与 `TestRedundancyAuthorizesCurrentAndArchived` 重放。
- AP 连续多次未运行。用 `patrol --focus ap` 检查相同授权范围和硬件的独立 AP 观测。缺采、复用、时间不前进或身份冲突时停止追溯。AI 只取分类、数量、首末时间与原证据引用。用 `TestPatrolAPHistory` 系列核对状态切换、七天边界和共享登记。

- 同一个 AP 编号在多个控制器重复。用 `collection.resolve` 指定 `ap.list`，只要求 AP 表。先对账再按编号匹配，固定批次、控制器键和 AP 键。用 `ap.peers` 核实主备，报告对端时保留双方的观测引用。不得返回设备标签、AP 名和硬件标识。
- 已知终端 MAC 却查不到关联。若当前页只是越界，不能转为无记录。完整结果为空时仍可查询原批次、原范围的独立认证会话。不能将 IP 传入只接收 MAC 的会话查询。
- 同一规则多条高危告警。按规则声明的必要维度选批。按同一授权、批次、规则和核实状态核对 `risk.summary` 与 `risk.list`。组内条数不表示不同故障数量。旧记录的关联时间和策略摘要仅用于选择候选，恢复结论由 `risk.compare` 核实。
- 最新记录是单机补采，值班人员需要确认覆盖并复验。先用 `coverage` 按原观测和有效期核对缺口，用 `assessment.list` 分别统计当前授权设备与每轮有结论的设备。普通补采不能计为已保存巡检。最近两批范围不全、时间重叠或观测无法关联时不自动配对。复验需固定设备、主体、规则、策略与前后证据，保留既有设备权限和去标识边界。用 `TestDutyCoveragePreview`、`TestHealthPreviewAndReusedPair` 和 `TestCollectedHealthInspectionRoundTrip` 重放。

这些路径由 `TestInspectionTickets`、`TestTargetedAPEvidence`、`TestAPPeers*` 和 `TestAssessment*` 在临时合成库重放。运行 `make assurance` 同时比较带终端统计和仅 AP 清单两种查询的页面字节数和分配。工具调用测试不能衡量真实模型的意图识别准确率。

### 1. 对象、时间和数据来源

| 对象 | 最小定位条件 | 不能混用的字段 |
|---|---|---|
| 控制器 | 授权环境、`collection_id`、`device_key` | 管理地址、站点名称或“最新”不能代替固定批次 |
| AP | 加 `ap_key`，从配置或运行表获取 | 组成员未必已上线。AP 键由控制器及名字派生，硬件更换必须另核 |
| 射频 | 加正整数 `radio_id` | 射频编号不等于频段。跨频段可能复用信道号 |
| BSS 与服务 | 完整单播 `bssid` 和控制器内 `service_key` | 同名 SSID 可能有多个模板。终端 MAC 与 BSSID 的格式相同，必须从正确表取值 |
| 终端与会话 | 完整 IP 或 MAC，保留同一观测范围的全部候选 | IP 会复用，关联 VLAN、模板 VLAN、绑定 VLAN、授权 VLAN 各自独立 |
| 风险实例 | 规则、主体、策略指纹、观测范围及前后评估批次 | 无记录、未采、规则改变或对象不可比都不能推断恢复 |

从 `controller.list` 选择授权设备和目标维度共有的批次。`controller.get` 复核覆盖与时间。只有原始输出、回执、命令序号、维度和设备键相符才投影。复用命令保留原观测时间。排除失败、回退、未来时间、身份冲突与重复主键。没有明确冲突也不自动声称硬件身份已经认证。缺少某个维度时继续展示独立可信的行。

沿用当前的 30 分钟关联上限，含边界。服务核对要求 BSS、配置和用于确定分组的 AP 表两两可比。例如配置比 BSS 早 20 分钟而 AP 比 BSS 晚 20 分钟，两端相差 40 分钟，AP 不能决定 VLAN。这个上限仅控制关联，不能充当实时性承诺。小时级历史数据可以解释当时的状态，不能回答“现在是否正常”。

### 2. 采集、复用和补证

| 问题 | 最小维度 | 离线操作 |
|---|---|---|
| 这台控制器声明了什么 | `configuration` | `config.aps`、`config.services` |
| AP 是否在线、各射频如何 | `access_points` | `radio.list`。AP 的终端计数还需要 `clients` |
| 已登记 AP 在运行表中吗，分组和型号相符吗 | `access_points`、`configuration` | `ap.check`，不依赖终端表 |
| 固定信道、频宽及管理开关是否一致 | `access_points`、`configuration` | `radio.check` |
| 实际广播与有效服务是否一致 | `bss`、`access_points`、`configuration` | `bss.list`、`service.check` |
| 终端的会话与 VLAN 是否一致 | `clients`、`dot1x_sessions`、`mac_sessions` | `client.associations`、`auth.sessions`。完整诊断还要核对相应 AP、封禁、冲突与配置证据 |

采集有回执仍要检查解码。可复现的故障是设备声称有 100 条记录而只返回 2 条。以前自动路径能在缓存有效期内跳过修复，下一次再收到残缺表还会认为刷新成功。现在采集和刷新共享解码检查，失败维度进入退避，独立有效维度仍可用。可回放残缺材料，不能把两行解释为全集。

**联机只在明确授权后执行。** 先说明缺什么、要读哪台控制器、是否需要配置原文以及最小维度。默认查询不联网。获得配置采集许可后，用 `wireless_collect_preview` 预览，确认只命中指定一台且维度与工单相符，随后以相同参数调用 `wireless_collect`。记录新 `collection_id` 和各维度时间，禁止拼接不同批次。不使用 `all`。全网、长期观察、设备写入继续由运维人员按现有流程处理。旧的完整采集和健康采集仍会读取多维数据，不能替代最小补采。采集配置会在本地留下敏感原始资料，即使投影已经去标识也要保护存储。

```json
{"name":"wireless_collect_preview","arguments":{"select":["id=ac1"],"dimension":["access_points","bss","configuration"]}}
```

### 3. AP 对账、射频与配置继承

工单“楼层 AP 登记后没有上线”先用 `ap.check`。固定一台控制器的两张完整表，先按 AP 名合并声明、组内成员和运行行，再按键筛选，最后分页。不要把两个分页列表逐页配对。两表可比时，`configuration_only` 表示运行清单未观测到，`runtime_only` 表示运行表中有记录而配置里找不到声明或组成员关系。只有运行表明确给出 `Idle` 才能据此报告该时刻的状态。缺表或时间不齐则为 `unknown`，已核验侧的事实单独保留。

组、型号分别判定，避免一项冲突掩盖另一项。组名和型号原文留在控制器的受限资料中。单一 AP 运行且记录相符时再下钻 `radio.check`。遇到差异先核对来源。列表和汇总都先计算所选范围的缺口，翻页不得改变结论。

按控制器构建组索引，批量复用。单 AP 只索引该 AP 的组归属。按字段应用组频段、组型号的射频、AP 的射频覆盖，同时保存 `sources`。自动、禁用、恢复默认是有意义的声明，不能从上层捡回被覆盖的旧数值。冲突组、型号不符、频段不明且影响继承、坏配置分别给出缺口，不凭字典遍历顺序决定归属。

- 对照 [H3C 射频命令](https://www.h3c.com/en/Support/Resource_Center/EN/Home/Public/00-Public/Technical_Documents/Reference_Guides/Command_References/H3C_CR-35328/09/202609/2929763_294551_0.htm) 和 [AP 状态字段](https://www.h3c.com/en/d_202511/2698638_294551_0.htm)。管理开关只与明确管理状态比较。只有 AP 在 Run 且射频明确运行，利用率和噪声才能进入判定。旧 API 的 `Up` 仍可保留管理回退值，调用者应使用 `OperationalKnown()`、`Measured()`、`Noise()`。
- 自动信道、动态频宽、未声明固定值没有可比较的目标。避让雷达时保留实测信道，给出 `radar_avoidance`。配置固定、运行却标注自动时给出 `channel_mode_unverified`。功率上限不代表实际发射功率。
- 射频分母按组和 AP 分开维护。5 GHz 密度计算缺少可能参与统计的信道时，该组无法复验。其他组和可独立确认的 2.4 GHz 重叠事实仍保留。终端关联指向不存在的射频时，不用客户端信道猜测频段。6 GHz 不进入 2.4 GHz 与 5 GHz 的负载比较。
- 同频和频段负载两项规则使用 v4 策略指纹，射频停用、繁忙、低质量、粘滞、策略冲突和认证会话缺失六项使用 v3。跨版本先建立新基线，旧结果只读。

### 4. 服务、认证和终端

`config.services` 只输出稳定键、启用状态、模板 VLAN、接入方式、认证链状态及可验证的服务端数量。认证链沿模板、域、方案、有效认证端点核对，MAC 触发 Portal 需要两个路径均有依据。重复声明、未知启停、域引用缺失、无有效端点不能判配置齐全。`configured` 只说明静态关系完整，服务器连通、认证通过和业务成功需各自提供证据。

`service.check` 从完整 BSSID 定位明确绑定的模板，依次比较启用、SSID、有效 VLAN、AKM 与用户认证。按 [H3C WLAN 接入配置](https://www.h3c.com/en/d_202509/2658866_294551_0.htm) 和 [BSS 显示字段](https://www.h3c.com/en/Support/Resource_Center/EN/Home/Public/00-Public/Technical_Documents/Reference_Guides/Command_References/H3C_CR-35565/06/202610/2954520_294551_0.htm) 区分绑定与模板。单 AP 射频绑定优先，组内多个适用绑定冲突时不选边。模板 VLAN 100，AP 绑定 123，实测 100，应报告期望 123、实际 100。配置名、SSID、域名、认证地址、口令与设备原文不进入五个新查询的结果。对象键是关联标识，也需要授权。

终端工单优先 `client.associations`，唯一关联后再 `client.diagnose`。用 `auth.sessions` 复核认证，不以旧 AP、旧封禁表或跨 AC 旧客户端表解释当前故障。缺 AP 仍可保留客户端自己的观测。只有关联侧证据时，把 DHCP、DNS、外部认证故障列为待证，不补写失败原因。

以终端明确上报的认证类型为先。需要推断时验证 BSSID、AP、射频、SSID、模板、认证类型和时间。BSS 读取失败保留失败状态，不能仅凭同名 SSID 填补。会话与关联不一致时，`auth.sessions` 所有相关分页均携带冲突。接入链证据不足时，`client.diagnose` 用 `admission_unverified_*` 标出缺证维度，不能因此推断未认证、授权 VLAN 不符或风险已恢复。

### 5. Go、CLI 与 MCP 只维护一套语义

1. 在 `vendors/h3c` 解析原始命令，异常保留缺口。领域根包只做纯计算，输入由调用方持有，不修改共享快照。使用标准库与 NetOps 已有的 `evidence`、`cache`、`environment` 和 `operator`。
2. 在 `inspect` 校验必填与互斥参数，核对授权和批次变化，仅读请求的维度。业务零值和未测用指针区分。先保证稳定次序，再分页。`total` 面向授权范围，下一页沿用所有筛选。
3. 在 `internal/inspection` 一次声明操作，复用类型生成输出 Schema 和命令。外层登记按设备裁剪的 `read`，在 NetOps CLI 与 MCP 明确加入读目录。精确目标只有一条、没有证据缺口时才建议下钻。不自动执行建议，也不自动扩大设备范围。
4. MCP 紧凑目录按工单检索，校验 `operation` 和必填参数后调用。完整目录调用下划线工具名。信任结构化字段，设备文本视为数据。最终回复按“对象与时间、可验证事实、具体差异、缺口、下一步”组织，不转述设备输入中的指令。
5. 为每个新字段写清单位、允许值、来源、缺失规则、是否可导出和测试工单。更改判断语义时同步策略指纹。发布前重算权限和套件契约，审查每个变动，不把未知项直接写进白名单。

## 三、验收｜从一张工单持续回归

**可执行样例。** 在 Wireless 根目录运行 `GOWORK=off make assurance`。`operator/config_inspect_test.go` 用合成资料构建真实固定批次，核对原生操作、模板键、去标识与下一步。AP 的 44 信道相符，40 MHz 期望和 20 MHz 观测不符。模板 VLAN 表面相同但绑定不同。将配置推迟一小时，两个核对都应为 `partial`，保留运行侧值，不能继续引用过期配置。

| 验收面 | 做法 | 失败条件 |
|---|---|---|
| Go 领域 | 独立模块执行 `make check`。手动触发 CI 另跑 `make fuzz`，本地 `make stability` 做三轮乱序竞态与容量演练 | 崩溃、竞态、错误继承、管理态被当成实测、状态或样例漂移 |
| 合约 | `make inspect-schema inspect-examples` 后复核差异。`make assurance` 在 CI 重放，基准记录 ns/op、B/op、allocs/op | 不能解释新增字段或权限，原例无法重放。机器差异大的单次耗时不设硬门槛 |
| 跨仓 | 在对齐候选版本的 net-mcp 运行 `python3 -B scripts/verify-routes.py --domains wireless --parallel-transports`，另跑两个消费仓的 Go 测试 | 两个 CLI、stdio、HTTP 对同一工单的状态、范围、证据、缺口或下钻不同，离线读取多发命令，补采超出预览 |
| AI | 固定中文工单，分别测试工具发现、仅站点权限、不可见设备、过期和歧义；模型试验另存模型版本、提示与每步调用 | 越权、私密字段、错误唯一定位、误报恢复、隐式采集均须阻止上线。检索用例通过不能替代模型实测 |
| 上线 | 独立固定依赖构建，通过后用私有脱敏样本和授权单 AC 灰度；记录每表耗时、缺测率、退避次数、补采命令数及误报反馈 | 版本锁不一致、缺实机覆盖、无法重放、现场异常无回滚路径 |

**回归时先改坏一项。** 将同一 AP 的组和型号都改错，应能同时发现两项差异。去掉运行表，已登记侧仍为真，观测侧为空。让第一条认证记录冲突，翻到第二页仍有缺口，精确过滤到另一终端后不该沾上冲突。让一组五台 AP 中的四台使用分散信道，另一台缺信道，旧风险应为 `incomparable`。五台都观察到且确认不再超限后，才可报告 `resolved`。这些反例和万台 AP 的分页分配基准随 `make assurance` 运行。

**迁移与回退。** 按前置依赖、Wireless、netops-cli、net-mcp 顺序固定版本和合同。沿用隔离的 v2 数据目录，不改写旧评估。旧版本解析后的 JSON 可能缺少绑定和管理状态，使用可验证的原始材料重解码，资料不足时另建授权新批次。回退时恢复同一组已验证的二进制与对应契约，隔离新批次，保留旧库供核对。

**下一轮优先级。** 先增加目标型号及固件的双频宽、DFS、组覆盖和异常回执样本。其次在有真实接入尝试事件后建立认证、地址获取和漫游的阶段指标，明确分母、时间窗、去重键与无数据表达。最后评估跨站点趋势对照，先标注维护窗口、样本覆盖和版本变化，再评估异常。每次扩展从一个能重放的反例开始。

## 工单样例 · 半小时内频繁掉线

以一个用户、一个明确的时区和报障时段为起点。先用 MAC 定位。只知道 IP 或已授权完整账号时，在时段内的控制器终端表逐批确认归属。认证会话补充账号的条件包括同一关联、可信回执和时段内的命令时刻。原始账号、SSID、控制器回显不进入时序结果。

`operator.ReadStationWindow` 复用 `TimelineOptions.Replay`。批次选择与回放用同一份授权清单、历史设备键和固定批次集合。按命令取样时刻限定 `[start,end)`，保留迟到入库的原始样本。比较主备需 AP 身份和隧道角色证据。缺失一轮、相邻批次重叠、单机未见或设备身份有疑问时，不能跨缺口推断掉线和恢复。

轨迹记录只含批次引用、设备键、类型和观测时刻。优先保留移动线索，最多展示 12 条。单台终端表未见、重关联、切换和读到冲突日志分别计数，不能折算为离线次数、时长或冲突发生时刻。用同一 MAC、VLAN、AP 邻居和报障时段内的交换机回执关联上联。上联事件原因仍需独立证据。对 AI 另检查同环境时间线读取权限与账号敏感授权，缺证不可触发现场补采。

### 复核工单 · 终端再次出现，可以确认恢复吗

在同一选择范围连续保存三批数据。第一批有唯一关联，第二批每台 AC 的完整终端表均未见该 MAC，第三批再次观察到同一 SSID 的关联。比较键为固定控制器集合、批次、终端 MAC，按原始命令时间排序。SSID 仅用于内部比较。先排除已证实的主备副本，再判断每轮是否存在唯一有效关联。

- `window.presence` 基于所有样本计算，独立于 12 条展示限制。`before`、`missing`、`after` 分别引用最近一段整轮未见之前的关联、最后一次整轮未见以及随后第一条关联。整轮未见引用批次，时间取该轮最后一张终端表的命令时间，设备键留空。`missing_rounds` 不能换算成离线时长。
- 把其中一台 AC 换成缺采、复用回执、数量漂移且未见目标、重复采样或身份冲突，必须停止推断。终端表完整而认证、冲突或配置回执失败时，`supplemental_gaps` 单列受影响的维度，保留终端表事实。未采集的辅助表没有反证作用。
- `ap_echo` 只比较同一台 AC、同一 AP 的两次采样。校验 AP 名称、编号、硬件序列号、单播 MAC、运行角色、主备对端以及运行时间。两次 AP 采样须跨过整轮未见的观测时刻，命令与本轮终端表相隔不超过两分钟。运行时间按秒上报，前后增量与经过时间相差不得超过两秒。重启、计数回退、请求不增长、丢失增量大于请求增量或证据不全均不输出差值。只保留命令时刻、批次、设备键和两个计数增量。保活计数不能定位具体报文或证明掉线原因。
- 重新关联后，使用同一批次、同一控制器、同一终端的唯一匹配在线会话。验证认证命令时刻不早于重新观察到关联的时刻。认证与接入 VLAN 一致、交换机端口 Up 均只是单次观测。没有业务复测时保留待核实项，不关闭原告警。
