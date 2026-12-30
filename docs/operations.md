# 无线值班与报障手册

## 一、接班时先核对范围和证据

```sh
wireless summary --environment lab --offline
wireless health --environment lab --offline
wireless health --environment lab --focus evidence --detail
wireless status --environment lab
```

`summary` 第一屏给出已观测与所选 AC 数、AP、终端和观测窗口。在线率的分母是状态明确的 Run 与 Idle，未知状态单列。每台控制器的行使用原始口径。跨控制器汇总只归并已核实的副本，保留竞争记录。一个 MAC 可有多条关联，不能把 MAC 数直接当作人数。不同时间的表不能当作同时在线的证明。

`health` 第一行保留全部原始告警的严重度分布。规则执行次数按规则与控制器的组合计数。一项检查即使有发现，也可能只评估了部分对象。漫游历史缺失单列，单独缺少这项可选历史不会使退出码变成 1。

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

AP 历史只用于文本解释。采用近 7 天同一控制器、AP 名、有效序列号与相容 MAC 的独立观测。当前样本及相邻间隔最多 24 小时。至少三次连续 Idle 且跨 24 小时才标记持续离线，至少两次状态转换才提示反复上下线。缺表、采集失败、复用、采样时间倒退、冲突、换机或过长间隔会中断连续判断。固定快照不拼接其他批次。重新观测到 Run 只表示采到了运行状态，风险复验另行判断。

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

`auth` 的本地文本查询可用同一 AC 的终端表核对关联。实时请求仍只采集原有会话维度。认证方式不明时，同 MAC 会话不足以确认授权 VLAN 不一致。确认差异后需核对动态授权与业务设计。IP 冲突历史只与报告 AC 的可比终端表对照，历史记录不能单独证明仍在冲突。地址或身份缺测时，无法排除其他占用，已观测到的两个不同 MAC 仍会列出。多 MAC 占用还需检查租约、网段和 VLAN。

本流程参考 [Cisco Catalyst Center 的终端时间线](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center-assurance/3-3-x/cisco-catalyst-assurance-user-guide-3-3-x/b_cisco_catalyst_assurance_3_2_x_ug_chapter_0111/t_monitor_and_troubleshoot_the_health_of_a_client.html)和 [Mist 的服务体验排查方法](https://www.juniper.net/documentation/us/en/software/mist/mist-wireless/topics/concept/mist-wireless-sle-troubleshooting.html)。先限定对象与时段，再看影响范围与异常证据。当前快照缺少全部接入尝试和连续事件，不能推出接入成功率、精确中断时长或主备切换次数。

## 三、复验与留痕

```sh
wireless inspect assessment list --environment lab
wireless inspect risk compare --environment lab --before "$BEFORE" --after "$AFTER"
```

从已保存的巡检选择前后两批。普通 `health` 和 `--live` 查询不会保存巡检结论。需要积累基线时，授权人员可执行 `wireless health --environment lab --collect --select site=hq`，该操作会连接所选设备并保存本轮评估。保持前后范围一致，确保获取新的独立证据。使用 `--max-age` 复用缓存可能得到一个已保存但不完整的批次。要复验时请省略该参数。

按设备、对象、规则、策略及观测时间复验，结果区分新增、持续、已恢复和不可比较。只有前次失败，后次明确通过，且身份、策略、回执、时间和必要佐证都可比，才能报告该项已恢复。对象消失、测量缺失或仅有重复回执均不能作为恢复依据。分页统计只覆盖本页，下一页命令保留筛选范围。

例如，空闲登记可能只提供序列号，AP 上线后才出现 MAC。复验“AP 未运行”时，同一控制器、同名 AP 在两轮中都有相同且唯一的有效序列号，其他硬件信息无冲突，才能将两种登记方式关联起来。全零序列号、重复标识、同名换机都不能单独证明恢复。任一侧 AP 表有解析提示，或补出的标识在另一轮属于同一 AC 下的其他 AP，也不能确认恢复。恢复结论只针对该条规则，仍需另查射频和终端体验。

所有示例使用合成标识。命令不会自动执行处置。已有自动化继续使用 `--json`，只读巡检筛选和症状展示不改变结果版本。测试使用 `make check`、`make assurance` 和 `make stability`。真实语料在仓库外用 `make corpus` 验证，输出只保留聚合统计。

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
