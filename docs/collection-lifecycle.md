# Wireless 采集、回放与复核

## 一、统一范围

一次采集先按环境授权裁剪控制器，再应用选择条件。多次 `--select` 取并集，单个条件内的多个字段同时匹配，最后应用 `--exclude`。真实执行必须传正向选择器或 `--all`，没有匹配设备时不会拨号。预览可省略选择器，动态清单未解析时返回 `dynamic_pending` 与部分结果。预览只核对范围、并发和时限，缓存命中由执行时实际证据决定。

```sh
wireless collect --environment lab --select id=ac1 --select id=ac2 --dimension clients --dimension access_points --dry-run --json
wireless collect --environment lab --select id=ac1 --select id=ac2 --dimension clients --dimension access_points --json
wireless cache refresh --environment lab --select site=hq --dimension configuration --json
wireless watch --environment lab --all --exclude site=branch --dimension clients --rounds 3 --json
wireless health --environment lab --select site=hq --collect --max-age 5m --json
```

## 二、能力和失败边界

| 操作 | 采集和证据语义 |
|---|---|
| collect | 缺省采集全部八维。多次指定维度会去重并按控制器顺序执行。原始维度互相独立。指定 max-age 只复用身份和证据已验证的完整数据 |
| cache refresh | 忽略年龄，强刷选中控制器和选中维度。与 offline、固定快照互斥 |
| watch | 缺省采终端列表，按设置另外运行 sweep。显式指定维度会关闭全量 sweep，结果中的 collection_id 指最后成功发布的批次 |
| client / roam | 完整 MAC 可使用单终端查询。射频负载及漫游轨迹按匹配结果有条件补采。单终端回显不能证明完整列表为空 |
| ap | 先限定控制器，再用 AP 名、地址、MAC 或序列号定位。H3C 采集整张 AP、BSS 与终端表，在本地关联并限定返回对象 |
| 历史 | 控制器身份包含逻辑视图。按维度分开比较最近尝试时间与有效观测时间。晚发布的旧值不能推进采样时钟。失败只提供历史引用，不将旧行作当前事实 |
| change | 计划冻结来源批次并预先登记保护引用。计划、执行报告与只读复核都给出 collections 和 refresh_dimensions。复核后按原授权范围单独刷新。静态黑名单来自配置，不能用 blocked_macs 代替 |

按维度读取时，同一批次中其他命令失败不影响已完整获取的独立表。例如，认证表完整、补充配置采集失败时，单查认证表可成功，查询配置仍显示失败。整机失败后只恢复终端表时，认证表仍保留失败，直至该表重新采集成功。身份或完整性异常不能按一般的命令失败忽略。

`publication=published` 表示已完成环境库事务。运行缓存的 `stored` 与已发布副本的 `batch_stored` 各自独立。兼容漫游日志和导出在批次提交后生成，检查 `sightings_status` 和 `export_status`。下游失败时保留批次，使用同一批次的 `members`、`model` 与 `reproject` 回放，避免因导出或日志故障重新拨号。趋势和漫游优先读取已验证批次，复用证据不增加采样数。配置正文、设备命令、凭据与导出路径不进入默认 MCP 模型。

## 三、升级与验收

更新批量脚本、服务文件和托管操作。原先无目标条件的自动采集需明确授权范围。过去 `cache refresh --select X --all` 中的强刷标志已移除，迁移成 `cache refresh --select X`。新旧条件混用会直接失败，单独使用 `--all` 会覆盖全部授权控制器。需要按有效期复用时改用 `collect --select X --max-age 5m`。只查看历史时使用查询命令或 `status --offline`。

保持外层 `gatework.operation.v2`。collect 和 collect.preview 的结果升级到 v3，watch 和 cache.refresh 升级到 v2。计划位于 `result.plan`，批次位于 `result.collection_id`。新客户端应先读 `result_version`。旧计划及快照保留原来的读回路径。启用跨库回收前，应核对旧的外部引用，禁止只按日期删批次。

部署前运行 `go test ./...` 和 `go test -tags scripted ./...`。合成设备测试覆盖多选、无匹配、强刷、迟到证据、部分失败、并发导出、历史时间边界与接入权限。
