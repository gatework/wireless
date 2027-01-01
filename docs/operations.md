# 无线值班与报障手册

## 一、接班时先核对范围和证据

先执行 `wireless patrol`。套件用户可以执行 `netops wireless patrol`，也可以从 `netops patrol --module wireless` 进入。同一环境的这三个入口读取同一批证据。无需填写批次号。

1. 看“最近采集”和“本次评估”。前者显示最近一次可见尝试及失败数，后者显示实际采用的批次范围。一次单机补采可能比常规巡检更新。若只覆盖 1/10 台 AC，先用“查看各控制器数据缺口”核对其他控制器。
2. 看规则命中和其中的待核实项。告警级别保持不变。高危 AP 未运行可能来自备机登记、预部署或停用，尚不能判断用户中断。运行 `wireless patrol --focus ap` 或用 `--detail` 展开，复制“查历史 AP 告警”，再从明细页复制“同批主备登记”命令。对端不可见时保留待核实状态。重复 MAC 复核要保留整个授权范围。
3. 对照“同批清单”或“历史清单”的时间和覆盖。清单完整只说明 AP 表可核验。历史清单下仅列按当前策略重算的 AP 未运行和重复 MAC 待核实项，缺少某一行不等于该项通过。它们不计入本轮统计、退出码或恢复判断。限定规则、变化或仅失败时会省略此参考。
4. 判断变化前先核对常规回执。没有可比的两轮时，`--changes` 空结果不能说明没有变化。`netops schedule plan` 只预览计划。常规调度、人工补采、保存巡检结论是三个不同操作，前两者的执行情况也不能从基线缺失推断。

### 交班时怎样追踪同一条问题

```sh
wireless patrol --detail
wireless patrol --event "$REF" --detail
wireless patrol --before "$BEFORE" --after "$AFTER" --event "$REF" --json
```

从明细复制事件或关联组引用给 `REF`。日常查看无需填写批次。事后按原批次重放时，`BEFORE` 和 `AFTER` 取自同一环境中两份可比较的巡检记录。

- `e_` 开头的事件按环境、规则、控制器和稳定对象标识生成。AP 名称相同不足以证明是同一台设备。主备的注册告警各自保留，可用物理 AP 关联组一起查看。无法核对身份的告警仍显示在列表中。
- `g_` 开头的关联组仅用于本批次。相同设备、物理对象或清单站点需要在五分钟内有有效观测。站点取自控制器清单，不能据此推断 AP 的实际楼层。组内数字按原始告警计数，各组可能重叠。
- 同类告警优先看 P1，再看 P2。已核对影响对象的严重命中或新增、恶化的高危命中排 P1。其他可核实命中排 P2。证据不足、影响待核或规则已通过的条目排 P3。AP 未运行仍保留原始告警。
- `event.basis=saved` 表示依据已保存的评估或已启用的常规调度证据。`preview` 表示本次离线推算。查询不写事件表，历史可追溯范围受原始证据保留期限制。同一引用可跨轮次复用，不能证明故障一直持续。
- 只有可比较的上轮失败与本轮有效通过才能给出 `rule_passed`。这仅说明该规则通过。查不到事件、策略变更、过期或缺失观测均不能证明用户业务恢复。

### 按问题查证

| 值班问题 | 命令 | 判断方法 |
| --- | --- | --- |
| 为什么刚采过还显示过期 | `wireless coverage` | 对照每台 AC 的八个维度。AP 与射频来自同一张表。退表示使用先前可用观测，复表示复用 |
| 哪一次尝试失败了 | `wireless coverage --verbose` | 核对 UTC 尝试时间、失败原因、原观测时间和逐维度有效期。可加 `--select site=hq`、`--exclude id=ac2` 缩小范围 |
| 怎样补齐过期或缺失的数据 | `wireless coverage` | 看本页缺口总数，复制末尾带 `--dry-run` 的预览。逐台缺口不同或只显示部分控制器时，先核对其中一台 |
| 哪些风险在第二轮通过了检查 | `wireless inspect risk compare` | 只比较已保存的巡检，复验结果限于当时的观测。不能确认时按提示核对批次 |
| 为什么 AP 有记录，终端数却是横线 | `wireless inspect ap list --inventory-only` | 终端表缺失或总数与记录数不符时，先按提示查看同一历史批次的 AP 清单。横线表示终端数未核实 |
| AP 是刚掉线还是长期未运行 | `wireless patrol --focus ap --detail` | 查看每条的独立样本数、状态变化次数及首末时间。一个 Idle 样本只能说明当时未运行 |
| 两台控制器各报一条是否重复 | `wireless redundancy` | 先看批次覆盖和时间。核对主备配对、共同登记与同角色冲突。复制同批 AP 对端查询验证样本 |
| 本轮是否也能证明这种配对 | `wireless patrol --focus redundancy` | 只在本批证据完整时给出关系计数。缺证时可查历史清单，禁止把历史计数加到本批 |

简版巡检默认每页 3 条，下一页保留原环境、聚焦范围和筛选。用 `--detail` 或 `--verbose` 展开证据和复核命令，默认每页 50 条。JSON 默认每页 10 条。按 `--limit` 设置页长。巡检使用当前授权范围，按设备缩小范围时使用 `coverage` 和 `redundancy` 的选择器。

一组堆叠有一个逻辑管理入口时登记一次。两台主备各有管理 IP 时两台都登记，同批采集。单侧可见还可能来自授权范围、未配置双隧道或独立部署，需进一步核对配置意图。示例最多给出 3 个可复核对象，不能据此计算比例。

想看本地快照的全网分布、原始严重度和逐项缺口时再运行以下命令。

```sh
wireless summary --environment lab --offline
wireless health --environment lab --offline
wireless health --environment lab --focus evidence --detail
wireless status --environment lab
```

`summary` 第一屏给出已观测与所选 AC 数、AP、终端和观测窗口。在线率的分母是状态明确的 Run 与 Idle，未知状态单列。每台控制器的行使用原始口径。跨控制器汇总只归并已核实的副本，保留竞争记录。一个 MAC 可有多条关联，不能把 MAC 数直接当作人数。不同时间的表不能当作同时在线的证明。

`health` 第一行保留全部原始告警的严重度分布。若没有任何规则运行且没有发现，首行显示“无法评估”，省略告警与分组的零值。此时若也没有 AP 记录，主备数量同样无法判断。规则执行次数按规则与控制器的组合计数。一项检查即使有发现，也可能只评估了部分对象。漫游历史缺失单列，单独缺少这项可选历史不会使退出码变成 1。

| 值班顺序 | 首先核对的证据 | 容易误判的情况 |
| --- | --- | --- |
| 优先处理 | 已关联无 IPv4、缺少所需认证会话、差质量或弱信号集中、乒乓漫游 | 当前采样有异常，应用是否中断仍需结合用户报障 |
| 重点关注 | 近期 Run 转 Idle、反复切换、隧道 Echo 丢失、繁忙射频、疑似粘滞 | 缺乏端到端测量，无法确认业务中断时长 |
| 建议优化 | 许可余量、同频规划、频段分布、漫游策略和接入配置 | 核对设计意图、终端能力、例外范围和变更窗口 |
| 待核实 | 缺乏运行历史的 AP、空闲双登记、射频 Down、跨 AC 同 MAC、历史 IP 冲突 | 不能直接认定设备故障、主备切换或已恢复 |

同一规则按优先级和原始严重度分组。分组维度中的 AP 数按已核实的物理对象计数，AC 数包含合并告警的参与控制器。各组可能涉及同一对象，不能相加当作总影响。默认列出前 10 组，`--limit 0` 展开全部。原始高危即使被分入待核实仍会触发 `--fail-on high`。

`--focus` 可选 `ap`、`redundancy`、`rf`、`client`、`auth`、`security`、`evidence`。`--severity` 精确筛选原始级别。`--detail` 展开对象、实际值、期望、时间依据及核实建议。明细沿用默认 50 行限制。规则覆盖和隧道关系独立于告警级别。筛选只作用于文本，`--json`、保存结果和监控阈值均覆盖完整选择范围。证据不完整时仍按原有退出码约定处理。

`health --focus evidence` 先区分缺表和表内样本不足。缺表时看 `status` 的回执。已采到 AP 表时，先核对 Echo 请求数是否满足策略门槛、射频是否有运行状态和有效测量。已采到终端表时，先核对认证方式和会话是否能唯一匹配。用 `--detail --limit 0` 查看每台 AC 和原始维度。跨表检查缺少观测时间或跨度超过 30 分钟时，普通巡检保留原始告警，值班页提示待核实。新采集的巡检不会据此确认通过。

`--fail-on` 命中任何原始告警时返回 3，即使其他控制器或表缺证。未命中且必要证据不完整时返回 1。遇到阈值告警仍要核对缺口，不能把其余对象当成健康。

`status` 列出影响判断的缺失表、解析提示、失败尝试和过期观测。补采预览只选取已授权的一台控制器和一个维度。先复核设备、维度和作用域。固定快照没有实时缓存有效期，也不会引导补采。

要核对一次采集中的 AP，直接运行 `wireless inspect ap list`。先看观测时间，再看状态和终端数。终端数为横线时缺少可核实的数据，只有数字 0 才表示当时未见终端。多台控制器的可用批次不一致时，按提示选一批或限定控制器。用 `wireless inspect controller list` 对照表格和完整批次号。详见[批次选择和翻页](inspect.md#值班时直接查-ap)。

## 二、按工单定位

### AP 未运行，或两台控制器报告同一台 AP

从历史清单查某台 AP 时，运行 `wireless inspect ap get 10`，将 `10` 换成 AP 编号、地址或短键。遇到重号，复制对应控制器的命令，或加 `--ac` 和管理 IP。进入详情后用提示命令在同一批次查射频、终端和 BSS。配置登记、运行表可见性和 CAPWAP 状态在 `wireless inspect ap check --ac 198.51.100.1` 中分别列出。仅有配置登记不足以认定离线。

```sh
wireless health --environment lab --focus ap --severity high --detail
wireless health --environment lab --focus redundancy --detail
wireless ap --environment lab --state idle
wireless ap --environment lab --abnormal
wireless ap AP-1F-01 --environment lab
```

堆叠的单管理入口只登记一次。独立管理的主备 AC 都加入同一轮范围，角色按 AP 判断。查看同批、两分钟内的硬件与角色证据。双主或双备需同时满足可比性和硬件唯一性，两个原始对象都保留。未配对可能是对端未选中或采样不同步。仅在同一对控制器已有有效运行主备证据时才合并符合条件的双端 Idle 登记，不能据此分配活动角色。细节见[主备归并审查](tunnel-review.md)。

`--state idle|run` 查询明确状态。`--abnormal` 使用已启用的 AP 未运行、Echo 丢失、射频 Down、信道繁忙规则，并保留同角色冲突。两者可以组合，对 JSON 也执行筛选。启用的检查缺少必要测量时保留已证实的结果，并报告不完整。AP 详情可见对端、关联和 BSS 的证据边界。

`ap` 和 `health` 用历史样本解释当前状态。采用近 7 天同一控制器、AP 名、有效序列号与相容 MAC 的独立观测。当前样本及相邻间隔最多 24 小时。至少三次连续 Idle 且跨 24 小时才标记持续离线，至少两次状态转换才提示反复上下线。缺表、采集失败、复用、采样时间倒退、冲突、换机或过长间隔会中断连续判断。固定快照不拼接其他批次。

`patrol --focus ap --detail` 用于判断这次未运行是否刚出现。最近两次从 Run 变为 Idle 提示疑似离线，24 小时内至少两次切换优先提示反复切换。至少三次独立观测均为 Idle、期间无状态变化且跨度达到 7 天，才提示长期未运行。相隔十分钟的两轮可以复验单项风险，无法证明 AP 已经长期离线。重新观测到 Run 也需要按原规则核实恢复。

### 用户报慢、无法接入、掉线或漫游异常

```sh
wireless client 192.0.2.10 --environment lab --symptom slow
wireless client 0200-5e10-0001 --environment lab --symptom connect
wireless client 0200-5e10-0001 --environment lab --symptom disconnect
wireless timeline 0200-5e10-0001 --environment lab --since 2h --include-absent
wireless rf --environment lab --band 5g --verbose
wireless auth --environment lab --method dot1x
wireless conflicts --environment lab --days 7
```

| 症状 | 重点证据 |
| --- | --- |
| `auto` | 默认按严重度和关联性排序，快捷查询唯一命中时使用 |
| `slow` | 信号、信道占用、同射频其他有效终端的质量及弱信号比例 |
| `connect` | 黑名单、认证方式、同一 AC 的匹配会话、授权 VLAN 和地址 |
| `disconnect` | 隧道 Echo、重启、跨 AC 记录与轨迹完整性 |
| `roam` | 往返 AP、粘滞线索、采样间隔和覆盖缺口 |
| `address` | IPv4 缺失、链路本地地址、VLAN、地址占用与历史冲突 |

症状只改变文本中的优先顺序和建议。多候选先缩小范围，无关联时保留会话、冲突和黑名单线索。同射频负载含本人，横向比较只计其他有效样本，缺测不作零分。射频概览用利用率 ≥70% 和噪声高于 −80 dBm 作为浏览提示，健康规则按巡检策略判定。频段参数作用于信道规划，AP 质量排名按全频段有效样本计算。

`rf` 的信道规划只统计明确处于运行状态的射频。AP 详情单独标明仅有管理启停信息的记录。AP 表与终端表或配置表相隔超过 30 分钟或时间未知时，分别跳过受影响的质量排名或策略比对，仍展示独立有效的信道证据。终端详情和概览仅在可核实的运行 AP 上使用射频频段，否则按终端信道估算。单靠信道号不能确认 6 GHz。弱信号筛选不会把缺乏同窗 AP 证据的终端归到该 AP。

同一控制器的采集批次可能重叠。历史批次顺序与终端表采样顺序冲突时，保留测量，在受影响的时段停止推算漫游和终端小时数。用 `timeline --include-absent` 核对中间是否有完整空表。

时间线、漫游和趋势都包含窗口起点，排除终点。跨窗口采集时，能核实来源、身份、摘要和时间的残缺回显按命令观测时间记录缺口，不能证明终端在线或离线。无法核实命令时按批次开始时间记录失败，复用缓存不算新采样。一次采集中的 AP 表和终端表都不完整时，同一周期计一次跳过，落在两个周期则各计一次。

`auth` 的本地文本查询可用同一 AC 的终端表核对关联。实时请求仍只采集原有会话维度。认证方式不明时，同 MAC 会话不足以确认授权 VLAN 不一致。确认差异后需核对动态授权与业务设计。IP 冲突历史只与报告 AC 的可比终端表对照，历史记录不能单独证明仍在冲突。地址或身份缺测时，无法排除其他占用，已观测到的两个不同 MAC 仍会列出。多 MAC 占用还需检查租约、网段和 VLAN。

本流程参考 [Cisco Catalyst Center 的终端时间线](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center-assurance/3-3-x/cisco-catalyst-assurance-user-guide-3-3-x/b_cisco_catalyst_assurance_3_2_x_ug_chapter_0111/t_monitor_and_troubleshoot_the_health_of_a_client.html)和 [Mist 的服务体验排查方法](https://www.juniper.net/documentation/us/en/software/mist/mist-wireless/topics/concept/mist-wireless-sle-troubleshooting.html)。先限定对象与时段，再看影响范围与异常证据。当前快照缺少全部接入尝试和连续事件，不能推出接入成功率、精确中断时长或主备切换次数。

## 三、复验与留痕

### 多台控制器同时无法连接

先用 `wireless coverage` 查看本页各维度的最近尝试。若多台同时显示 `unreachable`，先检查采集端是否在办公网或已通过 VPN 接入管理网。确认网络恢复前暂停补采，保留已有告警。单凭连接失败，无法断言 AC 或 AP 离线。

每种失败原因按 AC 去重，统计该原因对应的失败项目。同一台 AC 可能出现在多个原因中。某台 AC 的一条命令超时，之前已完成的表仍然有效。回退到旧观测时，同时显示最近一次失败和旧观测的时效。

用 `wireless inspect assessment list` 查看“已关联观测 / 总记录数”。如果 18 项检查全部跳过，列表会保留这一轮，显示 `0 / 18`。这轮无法提供通过或异常的独立证据。若从未取得过有效基线，接通管理网后仍需两轮同范围的有效巡检。只拿到一轮时，无法判断新增或恢复。

### 从采集缺口到巡检基线

先做离线预览。下面示例只看总部，主备控制器各有管理 IP 时应同时出现在预览里。

```sh
wireless coverage --environment lab --select site=hq
wireless health --environment lab --dry-run --select site=hq
```

覆盖表第一行的范围是当前授权清单，维度统计只覆盖本页。回退和复用属于来源信息，不能与过期、未采等数量相加。观测时间异常的项目应先核实设备时钟和有效期。单表补采只更新采集记录，无法把多次补采拼成一轮巡检。

巡检预览不连接设备，不保存评估。检查控制器、配置读取范围、并发数和超时。托管环境分别列出登录、单条命令、每台控制器的时限。即使每台 AC 的总时限充足，慢命令仍可能先超时。动态清单未解析完时，不能把预览当成最终范围。

获得采集授权后，执行一次 `wireless health --environment lab --collect --select site=hq`，该操作连接设备，读取含配置在内的八个维度，在本地保存证据和评估。先检查回执和覆盖。第二轮应在下一个获准的观测时间使用相同范围。省略 `--max-age` 时巡检重新采集，复用旧证据不能建立独立基线。

```sh
wireless inspect risk compare --environment lab --select site=hq
```

命令尝试选择最近两轮已保存的巡检。当前授权范围新增了控制器、两批覆盖不全、时间重叠或缺少可关联观测时，停止自动选择。不会跳过最近的残缺巡检找更早的成功批次。选择具体批次复验或翻页时沿用输出中的两个批次号。手工保存的结果不会生成调度回执，`patrol --changes` 自动比较仍使用常规调度记录。

### 为何常规采集已完成，评估仍不完整

先查看已配置的任务。若计划中有 `wireless.runtime`，再核对该任务的 `regular_receipt`，确认两次尝试的范围、覆盖与观测时间。

```sh
netops schedule plan --environment lab
netops schedule status --environment lab --job wireless.runtime --json
wireless patrol --environment lab --changes
```

`wireless.fast` 只读终端和两类认证会话。`wireless.runtime` 读七张运行表，配置由 `wireless.running_config` 单独读取。仅有运行表时，两轮可比较的规则仍会显示变化，缺少配置等证据的规则保留待核实。调度需要单独启用，`schedule run --once` 不产生常规回执。这些采集都不会向 `inspect assessment list` 写入巡检结论。

### 固定复查

```sh
wireless patrol --environment lab --detail
wireless inspect risk summary --environment lab --rule wireless.duplicate_mac
wireless inspect assessment list --environment lab
wireless inspect risk compare --environment lab --before "$BEFORE" --after "$AFTER"
```

`patrol` 展示本轮异常和变化。先看覆盖范围和观测时间，最近一次局部采集可能只覆盖一台 AC。`inspect risk summary` 则按所选规则查找授权范围内共同可用的批次。查看同一批次的明细时，请沿用汇总中的批次号。

上一轮缺少控制器或沿用旧终端表时，只要本轮具有完整的跨控制器证据，`patrol` 仍保留本轮重复 MAC 告警。此时变化为不可比较，影响待核实。若本轮缺证，也不能把先前的告警判为已恢复。

普通 `health`、`health --live` 和 `collect` 均不会保存巡检结论。用 `inspect assessment list` 查看已保存巡检，按目标范围选择前后两批。

按设备、对象、规则、策略及观测时间复验，结果区分新增、持续、已恢复和不可比较。只有前次失败，后次明确通过，且身份、策略、回执、时间和必要佐证都可比，才能报告该项已恢复。对象消失、测量缺失或仅有重复回执均不能作为恢复依据。分页统计只覆盖本页，下一页命令保留筛选范围。

例如，空闲登记可能只提供序列号，AP 上线后才出现 MAC。复验“AP 未运行”时，同一控制器、同名 AP 在两轮中都有相同且唯一的有效序列号，其他硬件信息无冲突，才能将两种登记方式关联起来。全零序列号、重复标识、同名换机都不能单独证明恢复。任一侧 AP 表有解析提示，或补出的标识在另一轮属于同一 AC 下的其他 AP，也不能确认恢复。恢复结论只针对该条规则，仍需另查射频和终端体验。

所有示例使用合成标识。命令不会自动执行处置。自动化继续使用 `--json` 并按 `result_version` 读取。`wireless.patrol`、`wireless.redundancy` 和 `wireless.assessment.list` 升为 v2。事件、部署预期和已关联观测范围只在相应操作中提供。测试使用 `make check`、`make assurance` 和 `make stability`。真实语料在仓库外用 `make corpus` 验证，输出只保留聚合统计。

### 离线验收记录

2026 年 12 月 29 日用同一份本地观测对比改造前后的命令。10 台 AC 均有过期数据，所选范围没有已保存的巡检基线。以下数字用于核对统计口径，不能代表当前网络状态。

| 值班问题 | 离线回放结果 |
| --- | --- |
| 34 条高危要核实多少台 AP？ | 904 行登记中有 82 条运行备侧副本和 4 条空闲双登记副本。归并后 818 台 AP，788 台 Run、30 台 Idle。34 条高危全部保留，待核实清单涉及 30 台 AP。 |
| 同一 MAC 是否能直接去重？ | 6,995 条关联涉及 6,991 个不同 MAC，4 个 MAC 存在多条关联。没有满足主备关联归并条件的副本，所有关联均保留。 |
| 查看低危会漏掉高危吗？ | `health --focus security --severity low --fail-on high` 仍返回 3。JSON 保留全部 145 条原始告警，展开 AP 高危明细仍有 34 条。 |
| 射频统计为何变少？ | 246 条只报告管理状态的信道记录中，57 条管理停用原本就未计入。其余 189 条管理启用从原 1,863 条中移除，保留 1,674 条运行射频，繁忙 10 条、高噪声 56 条均不变。483 台 AP 的排名和 9 条策略问题均与原结果相同。 |
| 7 条射频 Down 代表 7 台 AP 吗？ | 原告警按 AC 和频段汇总。按已确认的射频逐条回查，共 333 个射频，涉及 325 台 AP。仍需核对计划停用和配置。 |
| 跳过就要重新采集吗？ | 5 台 AC 合计 20 次 AP 相关检查缺少有效样本，其中 4 次 Echo、16 次射频或策略检查。另有 5 次终端准入或会话依据不足。相关表均已采到。 |
| 现在能确认恢复吗？ | 180 次规则与控制器组合中有 35 次跳过，含 10 次漫游历史不足。普通巡检返回 1 提醒缺证。没有前后两轮可比结论，不能标记恢复。 |
