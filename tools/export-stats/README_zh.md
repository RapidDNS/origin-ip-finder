# export-stats v0.1.0 历史版本说明

以下命令仅适用于 [v0.1.0 历史版本](https://github.com/RapidDNS/origin-ip-finder/releases/tag/export-stats-v0.1.0)。当前的统计代码已移至[内部包](../../internal/exportstats/README_zh.md)，不再单独构建或发布 `export-stats` 程序；当前主程序提供 `origin-ip-finder export-stats`（统计后默认探测导出文件中的主机名），并在 `origin-ip-finder scan --export` 中使用导出记录。

历史版本读取一份或多份 RapidDNS 导出的本地 CSV、ZIP 文件，合并统计、跨文件去重，列出数据异常的原因，无需 API key。

**写完报告并显示控制台摘要后，程序就结束了。** 它不会在线查询 DNS，也不会向 80 或 443 端口发送 HTTP 或 HTTPS 请求。报告中“独立 IP 数为 2”只说明计入统计的 A 和 AAAA 记录中有两个不同的有效地址，无法说明它们是否可访问、承担什么服务。

## 下载和使用

在 [v0.1.0 发布页](https://github.com/RapidDNS/origin-ip-finder/releases/tag/export-stats-v0.1.0)选择对应平台的文件。Windows 用 ZIP，Linux 和 macOS 用 tar.gz。macOS 的文件名中标有 `darwin`。Intel 和 AMD 的 x86-64 电脑选 `amd64`，苹果芯片和其他 64 位 ARM 设备选 `arm64`。可以用同一版本的 `SHA256SUMS` 核对下载文件。

解压后无需安装 Go。进入解压目录，Windows 在命令提示符里运行以下命令。

```bat
export-stats.exe --version
export-stats.exe --root example.com testdata\example.csv
```

macOS 和 Linux 在终端里运行以下命令。

```sh
./export-stats --version
./export-stats --root example.com testdata/example.csv
```

## 示例结果

自带的 CSV 有 11 行数据，其中 1 行属于其他根域。`--root` 只筛选文件里已有的记录，不会补查缺失的数据。

| 同一份 CSV 的统计范围 | 有效行 | 排除行 | 重复行 | 去重记录数 | 独立 IP 数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 整份文件，省略 `--root` | 9 | 2 | 2 | 7 | 3 |
| `--root example.com` | 8 | 3 | 2 | 6 | 2 |

指定根域后，示例中有 3 个不同子域名，根域和通配符单列。省略根域时，控制台显示不同名称的数量，JSON 中的 `distinct.subdomains` 为 `null`，表示未计算子域名数。

[查看 v0.1.0 的 Windows Terminal 运行截图和 HTML 报告](https://github.com/RapidDNS/origin-ip-finder/blob/main/tools/export-stats/docs/example_zh.md)

## 统计本地文件

统计自己的本地文件时，参数放在文件名之前，路径有空格时加双引号。

```bat
export-stats.exe "download.csv"
export-stats.exe --root example.com --out reports\review "first.zip" "second.csv"
```

不传 `--root` 时统计整份文件的独立名称，不猜测根域边界。传入根域时，根域本身和各级子域都在范围内，子域名数不含根域和通配符。国际化域名请用 Punycode。

每次默认在 `reports` 下新建一个目录。用 `--out` 指定输出时，请给出一个还不存在的目录。已有目录不会被覆盖。

| 文件 | 用途 |
| --- | --- |
| report.html | 浏览器离线查看和打印 |
| report.txt | 保存控制台统计内容 |
| report.json | 结构化汇总数据 |
| report.csv | 每项指标一行，供表格软件读取 |

## 数据口径

- 支持 UTF-8、BOM、带引号的字段和换行。兼容 `Domain,Address,Type,Date` 与 `Subdomain,Type,Value,Date,Timestamp`，按列名识别顺序。没有 Date 列时按日期缺失统计，忽略 Timestamp 等额外列。
- ZIP 中的 CSV 直接读取，无需解压。多个文件合并统计，同一份数据同时传入 ZIP 和解压后的 CSV 会增加重复数。
- 输入行数等于有效行数加排除行数。排除原因只记一次，依次判断列数异常、受限提示、名称无效、范围外和类型或记录值无效。
- 有效行数等于去重记录数加重复行数。记录按名称、类型、值、日期区分。忽略名称大小写和末尾的点，等价的不同 IPv6 拼写只算一个地址。
- IP 数只统计 A 和 AAAA 两类里格式匹配的地址，分别列出 IPv4 和 IPv6。其他类型仅做基础格式检查。记录类型分布按有效行数统计，包含重复观测。
- YYYY-MM-DD 和 RFC 3339 两种日期均可识别，按原文日期计。缺失日期和无效日期单列，其他字段有效时保留该行。导出中的记录日期不能用来断定首次出现时间。
- 月度分布统计有有效日期的记录行，包含重复行。控制台和 TXT 显示最近 6 个有记录的月份，HTML、JSON、CSV 包含全部有记录的月份。各月数量之和等于日期有效的行数。

只统计文件所含数据，无法据此推断根域是否已完整收录、当前部署状态或服务器台数。程序流式读取，内存占用随不同记录数量增长。全部 CSV 解压后的合计大小上限为 1 GiB，单条记录上限为 8 MiB。超限、列名冲突、损坏的 ZIP 或 CSV 引号错误会中止整批处理，不发布不完整的结果。

退出码 0 表示写出报告成功，1 表示读取、统计或写入失败，2 表示缺少输入文件或参数错误。有效记录为零时，摘要会明确提示。

[English guide](README.md)
