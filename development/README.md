# 本地 SDK 兼容验证

发布版本按 go.mod 独立构建。相邻仓库中正在开发的 netops 和 net-connector 同时调整了执行接口、专用数据目录和会话记录器。版本标签选择对应实现。开发中的 netops/store/recording 尚未发布，go mod tidy 会解析所有标签的导入，因此两个引用该包的文件通过 Go overlay 加入开发构建。

工作区同时包含 wireless、netops、net-connector、expect 时，可在 wireless 根目录运行下列命令。overlay 的相对路径从当前目录解析。

```sh
go test -tags=netops_next -overlay=development/netops-next.json ./...
go test -tags=netops_next,scripted -overlay=development/netops-next.json ./internal/bootstrap ./internal/cli
```

依赖发布并由模块统一升级后，保留对应的新实现并移除临时适配与 overlay。常规门禁仍为 `make check`，无需上述工作区。
