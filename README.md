# wireless

面向网络管理员的多控制器无线运维工具与 Go 库。它汇聚多台 H3C 无线控制器（Comware V7，R5474–R5814）的以下数据：

- AP、射频、BSS；
- 终端；
- 802.1X 与 MAC 认证会话；
- IP 冲突记录；
- 黑名单；
- 与认证相关的配置。

主要能力：

- 按 IP、网段、MAC、MAC 片段、账号或 AP 名跨控制器秒级定位；
- 展示终端的入网链路与信号质量，并做分层诊断；
- 全局巡检；
- 受控地踢下线或加入静态黑名单。

模块路径 `github.com/gatework/wireless`，要求 Go 1.26+。设计与方法论见 [docs/design.md](docs/design.md)。

查询默认读取已保存的快照并显示观测时间。`wireless health --collect` 先采集配置和运行状态，然后巡检。`--select` 限定实际访问的控制器，`--parallel` 设置并发数。

## 构建

```sh
make build          # bin/wireless
make check          # 规范门禁：fmt、tidy、vet、lint、arch、test、vuln
```

## 配置

复制 [examples/wireless.yml](examples/wireless.yml) 到 `~/.gatework/wireless.yml`。凭据放在同目录的 `.env` 中（权限 0600，参考 [examples/credentials.env.example](examples/credentials.env.example)），也可以直接用环境变量 `NC_H3C_WIRELESS_USERNAME` / `NC_H3C_WIRELESS_PASSWORD`。

YAML 中的相对路径以配置文件所在目录为基准。进程环境变量优先于凭据文件中的同名值；`WIRELESS_CACHE` 和 `WIRELESS_SNAPSHOT` 优先于 YAML，变量中的相对路径以工作目录为基准。可用 `--env-file` 指定凭据文件。没有 YAML 时默认读取 `~/.gatework/.env`，`--no-settings` 跳过自动发现。

采集目录是 `~/.local/share/gatework/wireless/latest`。每台控制器的配置和运行状态按管理 IP 放在一起，重复采集会更新对应记录。离线查询也读取这个目录。设置 `GATEWORK_COLLECTIONS_DIR` 可以一次更改四个工具的采集根目录。

## 使用

```sh
wireless collect                         # 采集清单中的全部控制器
wireless collection status               # 查看采集时间、覆盖范围和上次失败原因
wireless collection status --snapshot DIR # 重放历史回执，含没有成功回显的控制器
wireless summary --snapshot ./archive    # 只读分析指定快照
wireless snapshot import ./archive       # 将已保存的观测合并至本工具采集目录
wireless 192.0.2.10                      # 唯一命中时显示终端全景
wireless locate 192.0.2.10               # IP、网段、MAC、MAC 片段、账号或 AP 名
wireless locate d5c7 --select 'AC-*'     # 在选定控制器的已有观测中定位
wireless client 192.0.2.10 --collect     # 采集诊断所需的观测
wireless health --collect --max-age 10m  # 允许按维度复用十分钟内的完整证据
wireless ap 6FAP06 --weak 20             # AP 详情、射频、BSS 与弱信号终端
wireless auth --method dot1x --vlan 3100-3199
wireless conflicts --days 7              # 按模式归类：多 MAC 抢 IP / 两 MAC 互抢 / 偶发
wireless summary                         # 控制器概览与 SSID 分布
wireless health                          # 全局巡检（按规则汇总；--detail 明细；--fail-on high 用于监控）
wireless rf --band 5g                    # 信道规划、终端质量最差的 AP、射频策略问题
wireless roam                            # 全网乒乓与粘滞 Top N
wireless roam aa32-ed65-d5c7 --collect      # 单终端漫游时间线（含 AC roam-track）
wireless watch --interval 2m             # 积累漫游轨迹
wireless client disconnect plan 192.0.2.10        # 按 IP/MAC/账号踢下线，自动找到所在 AC
wireless block add apply 192.0.2.10 --save   # 默认全网所有 AC 封堵，在线处先封再踢
wireless block add plan -f incident.txt # 批量
wireless block list                      # 全网黑名单一致性
```

通用参数

- `--settings FILE`（兼容 `--config`）指定运行设置。`--environment NAME` 读取该环境清单中的无线控制器，按设备身份访问共享缓存。
- `--snapshot DIR` 只读分析该目录。要导入，请运行 `wireless snapshot import DIR`（兼容 `wireless cache import DIR`）。`--dry-run` 预览更新数量。在指定环境中，两条命令也支持配置备份目录。`wireless cache status --environment NAME` 显示所选控制器的回显数量、配置观测时间和最近采集状态。
- `--collection-dir DIR` 指定无线采集目录。设置 `GATEWORK_COLLECTIONS_DIR` 可统一调整各工具的数据根目录，无线结果位于该目录下的 `wireless/latest`。
- 查询默认使用已保存的数据，`--offline` 显式指定离线读取，两种方式都跳过凭据文件与 SSH。`--collect` 或 `--live` 先采集后查询。`--max-age 10m` 允许在这次采集中复用可核验、完整且足够新的观测。
- `--select` 和 `--exclude` 按名称、管理 IP、网段、地址范围、厂家、型号、站点、角色或标签筛选。两者均可重复，排除优先。命令 `wireless health --select "site=lab,role=wlc" --exclude "label:maintenance=yes"` 只检查 lab 站点未标记维护的无线控制器。配置的 `controllers` 项可填写 `site`、`role`、`model`、`labels`。`--controller` 和 `-c` 兼容 `--select`。`--parallel N` 指定采集并发。
- `--limit N` 控制列表长度，0 表示全部。`--verbose` 展开诊断项。
- `--format json` 或 `--json` 将带版本的结果写入 stdout。`--quiet` 隐藏 stderr 采集进度。

| 退出码 | 含义 |
| --- | --- |
| 0 | 查询或操作成功 |
| 1 | 证据不完整或操作失败 |
| 2 | 参数或配置错误 |
| 3 | 显式指定的 `--fail-on` 严重级阈值命中 |
| 130 | 收到中断信号 |

## 采集与快照

单独运行 `wireless collect`，或将 `--collect` 用在定位、巡检等查询上。显式采集会使用工作采集目录，即使 YAML 的 `snapshot` 或 `WIRELESS_SNAPSHOT` 指向历史快照。命令行同时指定 `--snapshot` 和采集会报参数错误。本次采集失败时，回执记录对应设备、命令与失败原因。仍可分析本次成功返回的维度。工作目录会保留各维度上一次成功的观测，下次本地查询显示其观测时间。已有完整观测时，JSON 的 `last_collection_failure` 单独给出最近采集失败的原因。所选控制器尚无观测时，状态与查询都返回退出码 1。

`wireless watch` 周期采集终端轨迹和全量观测。各轮次串行执行，`wireless collection status` 显示历史。采集和任务失败写入事件日志，可按配置发送 Webhook。示例见 `examples/wireless-watch.service` 和 `examples/wireless.yml`。

## 快照格式

```
<snapshot>/<控制器IP>/NN-<命令>.output   设备回显原文
<snapshot>/<控制器IP>/NN-<命令>.json     command、success、bytes、sha256、prompt、recorded_at
<cache>/.status/<IP>.json                最近采集时间与失败码
<cache>/journal/<日期>.jsonl              终端位置记录（漫游分析）
```

快照目录由 netops `store/snapshot` 读写，兼容 net-connector 批量采集的目录。读取时逐个校验大小与 sha256。写入时整目录原子替换，并按命令合并，所以部分采集不会丢掉其他维度。

## 作为库使用

```go
v := h3c.New(h3c.Options{})
st, _ := snapshot.Open(root)
captures, _ := st.LoadAll(ctx)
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
| 模糊 | `make fuzz` | 全部 H3C 解析器 |
| 私有语料 | `make corpus WIRELESS_CORPUS=~/Documents/Snapshots/wireless` | 真实快照，只输出聚合计数 |

## 工具运行设置

`wireless settings show --json` 显示配置路径及来源。`wireless settings validate FILE` 校验设置文件的字段与类型。

用 `wireless settings import FILE --dry-run` 预览默认位置，去掉 `--dry-run` 即可导入。默认位置的符号链接引用源文件，配置中的相对路径和相邻凭据继续从源目录读取。重复导入同一文件可直接成功，替换其他已有设置需加 `--replace`。

`wireless collect` 在 stderr 显示控制器总数和并发数，交互终端每秒原地刷新进度。按 Ctrl+C 时显示数量汇总。默认汇总本批终端、AP、认证会话等记录数量和数据完整性。默认文本模式结束时在 stdout 输出一次采集目录，使用 `--verbose` 查看各控制器的维度结果，或使用 `--json` 获取结构化报告。

`health`、`locate`、`summary` 的采集进度仅统计本次实际访问的设备。`--json` 同时输出观测来源、时间、缺失维度与采集回执。
