# origin-ip-finder

通过 RapidDNS 的历史 IP 记录查找可能的源站地址，实际请求后，再判断哪些地址仍返回当前网站的内容。

支持单个、批量查询，IPv4/IPv6，HTTP 80 / HTTPS 443，以及 JSON、JSONL、CSV 输出。CDN、云 WAF 和普通云服务器网段分别标记，网段数据可以独立维护。历史记录可以来自 RapidDNS API，也可以来自本地 CSV / ZIP 导出文件；两条路径都会自动进入同一套当前页面基线和 80/443 探测流程，`export-stats` 默认在统计根域导出文件后继续探测其中的主机名。

## 使用

从 [Releases](https://github.com/RapidDNS/origin-ip-finder/releases) 下载对应平台版本。支持 Linux、macOS、Windows，各提供 AMD64 和 ARM64。压缩包内附带独立的 `data/providers.json`。

需要 RapidDNS **Pro、Pro Plus 或 Max** 的 API 权限。在 Windows Terminal 的 **CMD** 标签页中：

```bat
set RAPIDDNS_API_KEY=你的API密钥
origin-ip-finder.exe scan -d app.example.com
origin-ip-finder.exe scan -l domains.txt --json results.json --csv results.csv
```

Linux / macOS：

```sh
export RAPIDDNS_API_KEY='你的API密钥'
./origin-ip-finder scan -d app.example.com
./origin-ip-finder scan -l domains.txt --json results.json --csv results.csv
```

也可以使用 `--api-key-file key.txt`。未指定时，会尝试复用 RapidDNS CLI 的 `~/.rapiddns.yaml` 中的 `api_key`。密钥只发给 API，不会发给被查询的网站，也不写入结果文件。

`domains.txt` 每行放一个完整主机名，不带协议、端口或路径。空行、`#` 注释和重复域名会被处理。国际化域名使用 punycode。仅用于自有或获授权的资产。

### 根域导出文件批量分析（默认继续探测）

历史记录有两种提供方式：RapidDNS API（单个或列表）和本地 RapidDNS CSV / ZIP 导出文件。两条路径都会自动进入下文同一套 80/443 探测流程。

拿到一整份根域导出文件时，`export-stats` 默认先分析统计，再探测文件里所有带有效 A/AAAA 记录的确切主机名：

```bat
origin-ip-finder.exe export-stats --root example.com export.zip --json results.json
```

这里没有额外的探测开关：打印统计摘要并写出 `report.html`、`report.txt`、`report.json`、`report.csv` 四份报告（位于 `--out` 或 `reports/export-stats-*`）后，程序会继续查询当前 DNS，并对发现的主机名执行 HTTP/HTTPS 探测。`--root` 同时限定统计、记录与探测主机名到该根域及其下级；省略时范围和主机名取整份导出文件。通配符和扫描器不接受的主机名会被跳过，最多选择 10000 个。此流程不需要 API key，探测参数与 `scan` 相同（见下文常用参数）。

如果只想探导出文件中的部分主机名，可以用 `scan --export`：

```bat
origin-ip-finder.exe scan --export export.zip -d app.example.com --json results.json
```

`scan --export` 不给 `-d` / `-l` 时，同样会发现并探测导出文件中所有带有效 A/AAAA 记录的确切主机名（给 `--root` 时按根域筛选）。导出历史只覆盖所给文件的内容，只使用该确切主机名的有效 A/AAAA 行，不跟随 CNAME 目标。API 专用参数不能与 `--export` 同时使用。JSON 报告会包含 `export_stats` 统计和 `history.source: "local_export"`；`--stats-out DIR` 还会把四个统计报告文件写入一个新目录。

## 验证过程

1. 从 RapidDNS API 或本地导出文件（`--export`、`export-stats`）读取并去重主机名的 A/AAAA 记录，保留记录日期及查询上限信息。
2. 查询当前 DNS，分别获取 HTTP、HTTPS 页面，默认每种协议取两次，检查当前内容是否稳定。
3. 使用各历史 IP 请求 80、443，HTTP Host 和 TLS SNI 保持原主机名。请求及同域跳转始终固定到候选 IP，跨域跳转会停止。
4. 比较完整成功响应的状态码、内容类型、正文长度、SHA256 和最终路径。只有标题、状态码相同不会判定匹配；空页面、截断页面和常见默认错误页也不会直接成为源站线索。
5. 查询独立网段库，标记 CDN/WAF、普通云服务器及未知地址，并输出判断依据。

HTTPS 使用正常证书校验。证书错误会明确输出 `tls_verification_failed`，不据此声称内容相同。动态网页、验证码、登录页或依赖 JavaScript 的页面可能无法完成精确匹配。

## 结果含义

| 结果 | 含义 |
| --- | --- |
| `matched_unclassified_ip` | 页面精确匹配，未命中已知代理网段，可作为源站候选 |
| `matched_cloud_host` | 页面精确匹配，位于普通云服务器网段，可作为源站候选 |
| `matched_known_proxy` | 命中已公开的 CDN/WAF 入口网段 |
| `matched_proxy_egress_range` | 命中 CDN/WAF 回源出口网段，不能直接当作入口节点或源站 |
| `matched_current_address` | 地址已在当前解析中，并非新找到的历史入口 |
| `matched_unstable_baseline` | 与某次当前响应一致，但当前页面未形成稳定基线 |
| `matched_generic_page` | 只匹配到通用默认页或错误页 |
| `no_content_match` | 没有合格的精确匹配，具体请求错误见明细 |
| `skipped_non_public` | 默认跳过私网及特殊用途地址 |

**“未命中网段库”不等于“肯定不是 CDN”，内容相同也不等于已经确认真实源站。** JSON 会保留每次请求的实际连接 IP、状态、正文摘要和网段来源，方便复核。当前解析中的地址、已知代理范围、变化基线和通用页面不会被直接标成 `origin_candidate: true`。

## 常用参数

```sh
origin-ip-finder scan -d app.example.com --path /login --concurrency 8 --timeout 12s --max-ips 100 --max-pages 10 --json results.json
```

默认每个域名最多获取 10 页 API 记录、测试 100 个唯一历史 IP；最多 8 个 IP 并发测试。达到 API 会员上限、分页上限或本地测试上限时都会提示。历史记录日期不是确定的 DNS 切换日期。

如果代理软件让系统 DNS 返回虚拟地址，可加 `--doh https://cloudflare-dns.com/dns-query`，通过 HTTPS 查询真实的当前解析。此时域名会发送给指定的 DNS 服务。

`--format json` / `jsonl` / `csv` 可用于管道，进度输出到 stderr。使用 `--export` 时，`--root` 限定记录、统计与发现的主机名范围；省略 `-d` / `-l` 时从导出文件中选择根域下的主机名，`--stats-out` 另存统计报告。`export-stats` 接受同一组探测参数（`--json`、`--csv`、`--format`、`--concurrency`、`--timeout`、`--path`、`--baseline-samples`、`--max-ips`、`--max-body-bytes`、`--max-redirects`、`--networks`、`--doh`、`--log`、`--color`、`--allow-private`），另有 `--out DIR` 指定统计报告目录；它始终会对发现的主机名继续探测，不接受 API 专用参数和 `-d` / `-l`。完整参数见 `scan --help`、`export-stats --help` 和 [英文说明](README.md)。退出码：`0` 完成（包括无匹配），`1` 运行或目标错误，`2` 参数、配置或输入错误（包括本地导出文件无效或无法读取）；出现部分错误时尽量保留已有结果。`export-stats` 同样遵循这些退出码：没有可探测主机名时统计完成后仍返回 `0`。

## 独立网段数据

```sh
origin-ip-finder networks info
origin-ip-finder networks lookup --ip 104.16.0.1
origin-ip-finder networks export --output providers.json
origin-ip-finder networks update --output providers.json
origin-ip-finder scan -d app.example.com --networks providers.json
```

`networks update` 获取本项目发布的已核实快照，校验通过后再替换本地文件；失败会保留原文件。它不会直接刷新所有厂商接口，也不会自动替换程序内嵌数据，扫描时需通过 `--networks` 指定更新后的文件。

可编辑 JSON 增加经过核实的网段，再用 `networks info --db providers.json` 验证。自定义文件会整体替代内置快照。

每组网段保存厂商、类别、入口/回源出口/普通云地址的范围含义、来源网址和核实日期。国内部分 CDN/WAF 厂商只在客户控制台提供地址，缺乏可公开核实的完整清单，这些覆盖缺口会明确列出，不拿整个 ASN 或云服务器网段冒充 CDN。详见 [网段来源与覆盖](docs/networks.md)。

## 导出文件统计与自动探测

```bat
origin-ip-finder.exe export-stats --root example.com --out reports\example "first.zip" "second.csv"
```

`export-stats` 读取本地 UTF-8 编码的 RapidDNS CSV / ZIP 导出文件，输出汇总，并把 `report.html`、`report.txt`、`report.json`、`report.csv` 写入一个尚不存在的新目录（未指定 `--out` 时使用 `reports/` 下的唯一子目录）。支持的列名组合包括 `Domain,Address,Type,Date`、`Subdomain,Type,Value,Date,Timestamp` 以及 `Hostname,Type,Value,Observed at`，日期列可省略。随后它会用同一份文件里的有效 A/AAAA 记录，自动探测所有确切主机名，流程和输出格式与上文 `scan` 相同；`--json` / `--csv` 还能保存合并后的完整报告。统计本身在本地完成、不发网络请求；随后的探测会访问当前公共 DNS 和各目标网站的 80/443 端口。`--root` 把统计和探测主机名限定在根域及其下级，省略时范围为整份输入。报告只含汇总数字，不列出域名、地址、记录值或输入文件名。原先独立的 v0.1.0 程序只输出统计；现在由这个子命令取代，计数口径见 [内部包说明](internal/exportstats/README_zh.md)，旧版截图见 [历史版本说明](tools/export-stats/README_zh.md)。

## 构建与发布

使用受支持的 Go 版本：

```sh
go test ./...
go vet ./...
go build ./cmd/origin-ip-finder
go run ./scripts/release.go -version v0.1.0 -out dist
```

GitHub Actions 会测试并生成六个平台的压缩包及 SHA256 校验清单。流程见 [发布说明](docs/releasing.md)。程序源码使用 [MIT](LICENSE)，网段数据保留其第三方来源说明。

## 识别准确性与国内外覆盖

当前12个条目并非12家独立CDN/WAF厂商：3个有入口网段证据、5个保守按回源范围收录、4个仅普通云归属；暂未导入国内厂商入口网段。仅靠这些范围不能保证准确，也不能确认站点是否启用了WAF。国内外名单、官方IP归属查询渠道、CNAME及响应指纹的作用与限制，见[识别准确性与覆盖调查](docs/detection_zh.md)。这些补充识别方式尚未接入v0.1.0。

## v0.2.0 响应证据与日志

控制台实时打印当前基线和历史 IP 的连接地址、状态码、正文长度/SHA256、TLS 验证、选定响应头及差异，并给出代理证据结论。绿色表示内容匹配或源站候选，青色表示进度或已知代理证据，黄色表示待核实，红色表示请求错误；以文字结论为准。

```bat
origin-ip-finder.exe scan -d app.example.com --color auto --log scan-events.jsonl --json results.json
```

默认自动写入 `logs/scan-*.jsonl`，`--log none` 可关闭。指定的日志文件必须不存在。`--color auto|always|never` 控制进度颜色，`NO_COLOR` 优先；机器格式输出与日志不带颜色。日志不保存 Cookie、Authorization 或正文，但会保留请求 URL，请不要在 `--path` 放密钥。详细证据保存在 schema 3 JSON（含 `history.source`，导出模式下另含 `export_stats`）；CSV 保持简表格式。

响应头规则有限覆盖 Cloudflare、CloudFront、Azure Front Door、Fastly、阿里云 CDN、腾讯云 CDN、华为云 CDN 和火山引擎 CDN，不能据此承诺全部产品或地区都可识别。普通 Server / X-Cache 不会单独确定厂商。网段与同厂商响应头相互印证才输出 `corroborated_proxy`，也不等于已确认开启 WAF。详见 [证据与覆盖清单](docs/detection_zh.md)。项目以英文为主，中文文档独立维护。
