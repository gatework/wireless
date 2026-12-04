# wireless

面向网络管理员的多控制器无线运维工具与 Go 库。它汇聚多台 H3C 无线控制器（Comware V7，R5474–R5814）的以下数据：

- AP、射频、BSS；
- 终端；
- 802.1X 与 MAC 认证会话；
- IP 冲突记录；
- 黑名单；
- 与认证相关的配置。

主要能力：

- 按 IP、网段、MAC、MAC 片段、账号或 AP 名跨控制器定位；
- 展示终端的入网链路与信号质量，并做分层诊断；
- 全局巡检；
- 受控地踢下线或加入静态黑名单。

模块路径 `github.com/gatework/wireless`，要求 Go 1.26+。设计与方法论见 [docs/design.md](docs/design.md)。

## 构建

```sh
make build          # bin/wireless
make check          # 规范门禁：fmt、tidy、vet、lint、arch、test、vuln
```

## 配置

复制 [examples/wireless.yml](examples/wireless.yml) 到 `~/.gatework/wireless.yml`。凭据放在同目录的 `.env` 中（权限 0600，参考 [examples/credentials.env.example](examples/credentials.env.example)），也可以直接用环境变量 `NC_H3C_WIRELESS_USERNAME` / `NC_H3C_WIRELESS_PASSWORD`。

YAML 中的相对路径以设置文件所在目录为基准。`WIRELESS_CACHE` 可覆盖本地缓存路径，环境变量中的相对路径以工作目录为基准。固定运行快照按 `--snapshot ID`、`WIRELESS_SNAPSHOT`、YAML 的 `snapshot` 顺序选择。联机凭据可由 `--env-file` 指定，进程环境变量优先于文件中的同名值。`--no-settings` 跳过自动发现的设置和凭据文件。

`wireless status` 同时列出有数据、缺档和仅有失败记录的控制器。用 `--json` 可读取每台控制器的维度观测时间以及已知的最近刷新结果。

旧脚本的 `wireless kick` 通过 `wireless change --plan --action kick MAC_OR_IP` 生成计划。用 `wireless change --show PLAN_ID` 审阅目标和回读命令后，使用 `wireless change --apply PLAN_ID --confirm PLAN_ID` 执行。

以 `lab` 环境为例，工具数据目录为 `~/.local/share/gatework/environments/lab/tools/wireless`。运行快照保存于所选环境，固定回放只使用快照内的控制器回显。Wireless 持续采集的本地漫游轨迹可通过普通缓存查询查看。

## 按采集 ID 复核无线终端

Go 调用方可使用 `adapter/associations.Read(ctx, database, collectionID, subject, selector)`。传入 `collect --json` 返回的 `result.collection_id` 和完整 IP 或 MAC。结果的 `controllers` 包含本次选中的控制器、客户端维度状态和采集失败原因。`candidates` 保留每个有证据的 AP、观测 ID 和时间。私有环境库还可按相同控制器与 MAC 对照接入 VLAN 和认证授权 VLAN。无线关联本身无法证明 VRF。

公开导出保留 AP 关联。历史库存元数据无法还原时，`inventory_basis` 为 `identity_only`，带设备筛选的查询会跳过这些成员。固定运行快照的 `roam MAC --since 1h` 以各控制器已保存命令的观测时间为窗口终点，`freshness.roaming` 保留窗口和缺测情况。

## 使用

```sh
wireless cache import ~/Documents/Snapshots/wireless --environment lab --dry-run
wireless cache import ~/Documents/Snapshots/wireless --environment lab  # 返回快照 ID
wireless snapshot list --environment lab
wireless snapshot show "$SNAPSHOT_ID" --environment lab
wireless summary --environment lab --snapshot "$SNAPSHOT_ID"
wireless 10.158.8.247                    # 之后：不写子命令，唯一命中直接给终端全景与结论
wireless status                          # 配置、凭据、缓存各维度数据时间、刷新失败
wireless collect                         # 并发采集全部控制器，写入本地缓存
wireless collect --select site=hq --max-age 5m  # 复用五分钟内身份和完整性已核对的观测
wireless find 10.158.152.184             # IP
wireless find d5c7                       # MAC 片段
wireless find 10.158.8.0/24              # 网段
wireless find 18620346                   # 账号（同时按 MAC 片段匹配）
wireless client aa32-ed65-d5c7           # 终端全景 + 分层诊断
wireless client 10.158.8.247 --live      # 先实时刷新终端与会话再诊断
wireless ap 6FAP06 --weak 20             # AP 详情、射频、BSS 与弱信号终端
wireless auth --method dot1x --vlan 3100-3199
wireless conflicts --days 7              # 按模式归类：多 MAC 抢 IP / 两 MAC 互抢 / 偶发
wireless summary                         # 控制器概览与 SSID 分布
wireless health                          # 全局巡检（按规则汇总；--detail 明细；--fail-on high 用于监控）
wireless rf --band 5g                    # 信道规划、终端质量最差的 AP、射频策略问题
wireless roam                            # 全网乒乓与粘滞 Top N
wireless roam aa32-ed65-d5c7 --live      # 单终端漫游时间线（含 AC roam-track）
wireless watch --interval 2m             # 积累漫游轨迹
wireless change --plan --action kick 192.0.2.10 --environment lab
wireless change --plan --action block --file incident.txt --save --environment lab
wireless change --show "$PLAN_ID" --environment lab
wireless change --apply "$PLAN_ID" --confirm "$PLAN_ID" --environment lab
wireless change --verify "$EXECUTION_ID" --environment lab
wireless block list                      # 从已保存的配置查看静态黑名单
wireless block list --live               # 联机核对控制器当前黑名单
wireless block list --environment lab --snapshot "$SNAPSHOT_ID"   # 从保存的配置核对黑名单
```

通用参数：

- `--settings FILE` 指定 Wireless 运行设置。
- `--environment lab` 选择设备环境。环境文件 `~/.gatework/environments/lab.yml` 的 `inventory` 指向设备清单。无线控制器的平台为 `h3c_wireless`。
- `--snapshot ID` 回放该环境内已导入的运行回显。上例的 `SNAPSHOT_ID` 和 `PLAN_ID` 分别取自导入和规划输出。
- `--cache-dir DIR` 覆盖 Wireless 本地缓存和轨迹目录。环境中的控制器回显存入该环境的共享缓存。
- `--offline` 仅读本地证据。`--live` 联机刷新本次查询所需的数据。
- `--limit N` 限制文本列表的显示条数，默认 50，0 表示全部。
- `--verbose` 在终端诊断面板中显示正常项。
- `--select`、`--exclude` 按清单身份、IP、网段或标签筛选控制器，例如 `--select site=hq`。在本地 `controllers` 条目中也可以填写 `id`、`site`、`role`、`model`、`labels`。
- `--json` 或 `--format json` 输出机器可读的 JSON。

退出码：

| 退出码 | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 未找到、数据不完整或已取消 |
| 2 | 错误 |
| 3 | 发现达到指定级别 |
| 4 | 变更执行结论待复核 |
| 130 | 中断 |

## 缓存与刷新

终端查询、控制器概览和巡检默认读取本地证据。用 `wireless status` 查看数据时间。要查看控制器当前状态，可用 `wireless find alice --live` 刷新本次查询所需的数据，或先运行 `wireless collect` 再查询。要按有效期补采，可运行 `wireless cache refresh`。

`wireless watch` 定期采集终端列表、记录终端位置。`--interval` 最短为 30s，默认使用 `watch.interval`。要定期采集全部维度，可在设置中配置 `watch.sweep`。运行历史可用 `wireless status` 查看。采集或作业失败会写入事件日志，也可配置签名 Webhook。服务与设置示例见 `examples/wireless-watch.service` 和 `examples/wireless.yml`。

## 快照格式

```
<snapshot>/<控制器IP>/NN-<命令>.txt   设备回显原文
<snapshot>/<控制器IP>/NN-<命令>.json     command、success、bytes、sha256、prompt、recorded_at
<cache>/.status/<IP>.json                最近一次刷新的时间与失败码（退避依据）
<cache>/journal/<日期>.jsonl              终端位置记录（漫游分析）
```

`cache import DIR` 按环境清单认领采集目录，生成固定快照并按观测时间合并到环境缓存。`--dry-run` 返回预计更新数和快照 ID。用 `snapshot show ID --json` 检查成员身份、状态、摘要和观测时间。一次导入只有部分命令时，查询的 `freshness.controllers` 提供所需维度的证据，缺测维度仍需补采。

## 作为库使用

```go
v := h3c.New(h3c.Options{})
captures, err := snapshot.ReadAll(ctx, set.RuntimeDir()) // set 为已打开的运行快照
if err != nil {
	return err
}
var snaps []*wireless.Snapshot
for _, c := range captures {
	snaps = append(snaps, v.Decode(c))
}
ix := wireless.NewIndex(snaps...)
q, _ := wireless.ParseQuery("aa32-ed65-d5c7")
for _, view := range ix.Find(q).Clients {
	fmt.Println(view.Controller.Label(), view.Client.APName, view.Access)
}
```

## 测试层次

| 层次 | 入口 | 说明 |
| --- | --- | --- |
| 单元 | `go test ./...` | 合成样例，不访问网络或设备 |
| 控制器脚本集成 | `make scripted`（包含在 `make check` 中） | 内存中模拟 H3C 会话，验证采集、缓存复用、终端变更与 watch 记录 |
| 模糊 | `make fuzz` | 全部 H3C 解析器 |
| 私有语料 | `make corpus WIRELESS_CORPUS=~/Documents/Snapshots/wireless` | 真实快照，只输出聚合计数 |

## 工具运行设置

设备选择、缓存与快照、输出格式和退出码遵循[网络运维 CLI 契约](https://github.com/gatework/netops/blob/v0.18.0/docs/cli-contract.md)。

`wireless settings show --json` 显示配置路径及来源。`wireless settings validate FILE` 校验设置文件的字段与类型。

用 `wireless settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。
