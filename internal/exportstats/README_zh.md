# 导出文件离线统计

[English](README.md)

`internal/exportstats` 是仓库主模块里的 Go 内部包。它只读取本地 RapidDNS 导出文件，不联网。主程序通过 `export-stats` 子命令提供统计并在统计后默认探测导出文件中的主机名，也在 `scan --export` 中使用它的地址记录；该包不再单独发布。

## 输入和输出

- `Analyze(paths, root)` 读取一份或多份 CSV、ZIP 文件。根域留空时统计全部记录，指定根域时只保留根域及其下级名称。筛选范围仅限已有数据。
- 返回的 `Report` 包含汇总数字、日期范围、月度分布和排除原因，不列出原始名称、地址、记录值或文件名。文件损坏时整批返回错误，不保留部分统计。
- `Report.WriteSummary(w)` 向指定位置写入和 `report.txt` 一致的摘要，最多显示最近 6 个有记录的月份。
- `Report.Save(dir)` 要求指定一个尚不存在的目录，一次写入 `report.html`、`report.txt`、`report.json`（格式版本 1）和 `report.csv`。HTML、JSON 和 CSV 保留全部月份。只调用统计功能不会写文件。
- `Observe(paths, root, hosts)` 与统计使用同一套读取与校验，同时返回按规范化确切主机名分组的有效 A/AAAA 记录。`hosts` 非空时只保留这些主机名的记录，空时保留所有含有效地址记录的主机名，内存占用随保留记录数增长。返回记录按主机名、规范化地址和规范化日期去重，地址与统计口径一致。这些记录用于本地导出的动态探测，不应写入汇总报告。`NormalizeRoot` 用于校验并规范化可选的统计根域。

## 用示例核对结果

[示例 CSV](testdata/example.csv) 一共 11 行。两种范围都会排除一行受限提示和一行无效地址。指定根域后，还会排除一行其他域名的记录。

| 统计范围 | 有效行 | 排除行 | 重复行 | 去重记录数 | 独立 IP 数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 整份文件 | 9 | 2 | 2 | 7 | 3 |
| `example.com` | 8 | 3 | 2 | 6 | 2 |

不同文件中的记录按名称、类型、值和日期去重。有效行包含重复行。指定根域后，示例中有 3 个子域名，根域和通配符单列。未指定根域时不计算子域名数。独立 IP 数只统计 A、AAAA 中格式匹配的地址，无法据此判断地址是否可访问。

支持 UTF-8 编码的 `Domain,Address,Type,Date`、`Subdomain,Type,Value,Date,Timestamp` 以及 RapidDNS API 导出的 `Hostname,Type,Value,Observed at` 表头，日期列可省略。ZIP 内的 CSV 直接读取，全部 CSV 解压后合计不超过 1 GiB，单条记录不超过 8 MiB。

在仓库根目录运行 `go test -count=1 -cover ./internal/exportstats` 和 `go vet ./internal/exportstats` 即可检查该包。

[v0.1.0 的历史截图](../../tools/export-stats/docs/example_zh.md)展示的是当时的独立程序。
