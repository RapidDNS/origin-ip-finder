# IP 分类数据库：范围、来源与缺口

默认数据为 `data/providers.json`，版本 `2026-12-20.1`，核实日期 **2026-12-20 UTC**（本机北京时间 12 月 21 日）。本次实际读取了下列官方公开数据源；Sucuri 来自官方文档中的五条范围，其余来自公开机器可读 feed。未使用第三方 ASN 聚合列表填充 CDN 数据。

当前收录 **12 个供应商/产品、17,681 条 CIDR 分类记录**。这个数字含不同用途之间的合法重叠，不是独立 IP 数或全球覆盖率。AWS `AMAZON` 与 `CLOUDFRONT`、AzureCloud 与 Front Door 可以同时命中；查询保留全部证据。

## 如何解释命中

| 字段 | 含义 |
| --- | --- |
| `category: cdn` | 来源明确属于 CDN 服务的地址集合；仍需结合 scope。 |
| `category: waf` | 来源明确属于云 WAF 的地址集合；不代表站点开启了某项规则。 |
| `category: cloud` | 云服务地址归属，不能推出 CDN、WAF 或源站身份。 |
| `scope: edge` | 官方明确说明为访客访问服务的入口地址。 |
| `scope: origin-egress` | CDN/WAF 连接源站时使用的出口地址，不能单凭它把 DNS 答案判为边缘节点。 |
| `scope: edge-and-origin` | 官方资料支持共享反向代理入口及回源范围。 |
| `scope: cloud` | 普通云范围，只提供归属背景。 |

`Match.IsEdgeProxy()` 仅对 `cdn/waf + edge/edge-and-origin` 返回 true。`Lookup` 未命中返回空切片，上层必须显示 **unknown**。未命中、仅命中 cloud、或仅命中 origin-egress，都不能解释为“没有 CDN”或“确认源站”。IP 命中也不验证域名、租户、WAF 开关及源站配置。

## 已收录的官方范围

以下各行的核实日期均为 2026-12-20 UTC。`partial` 表示产品覆盖存在边界；即使完整读取了某个 feed，也不宣称覆盖该公司全部网络。

| 供应商/产品 | 条数 | 分类 / scope | 官方数据源与解释 |
| --- | ---: | --- | --- |
| Cloudflare | 22 | cdn / edge-and-origin | [IPv4](https://www.cloudflare.com/ips-v4)、[IPv6](https://www.cloudflare.com/ips-v6)。[官方说明](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/)描述代理域名共享的地址与回源访问；不保证 BYOIP、中国网络或其他产品完整覆盖。 |
| CloudFront | 252 | cdn / edge | [AWS JSON](https://ip-ranges.amazonaws.com/ip-ranges.json) 中严格筛选 `service == CLOUDFRONT`。[边缘范围说明](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/LocationsOfEdgeServers.html)。 |
| CloudFront | 89 | cdn / origin-egress | 同一 JSON 中严格筛选 `CLOUDFRONT_ORIGIN_FACING`，不混入入口集合。[AWS 字段说明](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-syntax.html)。 |
| Fastly | 24 | cdn / origin-egress | [公开 API](https://api.fastly.com/public-ip-list)，读取 `addresses`、`ipv6_addresses`。[现行文档](https://www.fastly.com/documentation/guides/getting-started/concepts/fastly-ip-address-ranges/)承诺的是 CDN 连接源站的范围，故保守标为回源；隐私代理与 AI agent 的其他 feed 未导入。 |
| Bunny | 953 | cdn / origin-egress | [IPv4](https://api.bunny.net/system/edgeserverlist/plain)、[IPv6](https://api.bunny.net/system/edgeserverlist/ipv6/plain)，分别 603/350 条，保留 /32、/128；[官方用途](https://support.bunny.net/hc/en-us/articles/115003578911-How-to-detect-when-BunnyCDN-PoP-servers-are-accessing-your-backend)为后端识别/允许回源，地址变化频繁。 |
| Gcore | 1,805 | cdn / origin-egress | [公开 host 列表](https://api.gcore.com/cdn/public-ip-list)，读取 `addresses`、`addresses_v6`。[官方说明](https://docs.gcore.com/api-reference/cdn/ip-addresses-list/get-cdn-servers-ip-addresses)明确用于拉取源站内容；没有把 public-net-list 的更宽网段混入。 |
| Imperva | 12 | waf / origin-egress | [公开集成 API](https://my.imperva.com/api/integration/v1/ips)，确认 `res == 0`，读取 `ipRanges`、`ipv6Ranges`。[Google Cloud Armor 官方合作方列表](https://docs.cloud.google.com/armor/docs/threat-intelligence)也列出同一接口用于来源地址放行。访客入口完整性未获证实，因此保守保留为回源证据。 |
| Sucuri | 5 | waf / origin-egress | [官方故障排查文档](https://docs.sucuri.net/website-firewall/sucuri-firewall-troubleshooting-guide/)公开的源站放行范围。没有将历史安装示例或第三方 BGP/ASN 范围补成入口清单。 |
| Azure Front Door | 229 | cdn / edge | [微软 Public Cloud 20261214 文件](https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json)的 `AzureFrontDoor.Frontend`。[官方 service tag 语义](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview)。 |
| Azure Front Door | 249 | cdn / origin-egress | 同一文件的 `AzureFrontDoor.Backend`；[官方回源说明](https://learn.microsoft.com/en-us/azure/frontdoor/origin-security)。未导入 FirstParty / MicrosoftSecurity 特殊 tag。 |
| AWS | 9,493 | cloud / cloud | [AWS JSON](https://ip-ranges.amazonaws.com/ip-ranges.json) 的 `AMAZON`，按 CIDR 去重，包含 feed 中的区域。源 createDate 为 `2026-12-20-12-47-05`；[AWS 明示并非所有服务范围均发布](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html)，也不包含所有 BYOIP。 |
| Google Cloud | 1,169 | cloud / cloud | [cloud.json](https://www.gstatic.com/ipranges/cloud.json)，源 creationTime `2026-12-20T06:14:00.286821`。[官方说明](https://docs.cloud.google.com/vpc/docs/configure-private-google-access)为客户云资源的外部地址范围，不能直接当作 Google CDN 清单。 |
| Oracle Cloud | 1,121 | cloud / cloud | [OCI 官方 JSON](https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json) 的 `regions[].cidrs[].cidr`，源 last_updated_timestamp `2026-11-26T11:11:43.865595`。只标云归属。 |
| Azure | 2,258 | cloud / cloud | 上述微软文件的 `AzureCloud`；[官方下载页](https://www.microsoft.com/en-us/download/details.aspx?id=56519)的版本为 2026.12.14。仅 Public Cloud，不覆盖中国、政府等独立云文件；只标云归属。 |

来源的发布日期与核实日期不是同一概念：`verified_at` 记录本次读取/核实日期，`coverage.detail` 同时保留可获得的上游时间。版本陈旧或服务调度变化会造成漏报或误报，部署者需要重新核实。

## 国内主流厂商与其他缺口

本版没有声称具备国内 CDN 的完整 IP 覆盖。以下项目在 JSON `coverage` 中显式列为 `gap`，不产生无来源的分类结果。缺口表示本次未取得可验证的匿名公开范围，不等于厂商永久不提供任何查询渠道。

| 厂商 | 已核实的官方说明 / 本版边界 |
| --- | --- |
| 阿里云 CDN / ESA / WAF | [CDN L2 查询](https://help.aliyun.com/en/cdn/developer-reference/api-cdn-2018-05-10-describel2vipsbydomain)按域名、要求权限与带宽门槛；[WAF 回源范围](https://www.alibabacloud.com/help/en/waf/web-application-firewall-3-0/faq-about-the-cloud-native-mode)在账号控制台查看。回源范围不能泛化成全局边缘入口。 |
| 腾讯云 CDN / EdgeOne / WAF | [官方 IP 归属工具](https://cloud.tencent.com/document/product/228/10747)面向逐 IP 查询；[官方 FAQ](https://main.qcloudimg.com/raw/document/intl/product/pdf/cn_228_2966_zh.pdf)说明不提供全节点 IP 清单。没有调用需要账号的接口。 |
| 华为云 CDN / WAF | [CDN FAQ](https://support.huaweicloud.com/cdn_faq/cdn-faq-pdf.pdf)说明不提供所有节点与回源 IP；[WAF 文档](https://support.huaweicloud.com/intl/zh-cn/waf_faq/waf_01_0095.html)区分回源 IP 并要求结合控制台配置。 |
| 百度智能云 CDN / 云加速 | [CDN 工具文档](https://intl.cloud.baidu.com/zh/doc/CDN/s/Kjwvyeafn-intl)将 IP 列表导出提供给已开通服务的付费用户；本次未核实到云加速的匿名全局入口 feed。 |
| 网宿 / ChinaNetCenter / CDNetworks | 已查看[官方网站](https://www.wangsu.com/)，本次没有核实到匿名官方全球入口 CIDR feed。这个链接仅标识核实范围，不作为任何 IP 归属证据。 |
| 七牛云 | [官方 CDN FAQ](https://developer.qiniu.com/fusion/kb/4064/understanding-and-setting-up-the-way-back-to-the-source-host)说明回源 IP 会调整，需工单获取。旧版高防产品文档中的段没有当作 CDN 入口导入。 |
| 又拍云 | [高防业务文档](https://help.upyun.com/knowledge-base/service-configuration/)要求联系支持获取高防回源段；本次未核实到 CDN 全球入口 feed。 |
| Akamai | 本次未核实到完整匿名全球边缘 CIDR feed；[官方文档入口](https://techdocs.akamai.com/)不等于范围证据。特定产品/账号/属性的回源白名单不能冒充全网入口。 |

国内普通云的整个 ASN 也没有导入。即使以后补充了已核实的云地址范围，也必须标 `cloud`，不能据此推断 CDN。

## 独立文件与自定义数据

`data/providers.json` 是唯一权威数据文件；`data/embed.go` 在构建时嵌入同一份文件，不维护第二份副本。发布包中的 JSON 可以独立审查。库调用 `netclass.Load("")` 使用内嵌快照；`netclass.Load(path)` 使用指定文件，**替换而不是合并**默认数据库。

`data.DefaultJSON` 可复制到用户文件。加载时无网络请求，也不执行数据中指定的 URL 或脚本。`netclass.Parse(bytes)` 可以在安装自定义文件前校验完整内容。

最小格式示例（`192.0.2.0/24` 为文档保留段，**仅演示，不能当成真实厂商数据**）：

```json
{
  "schema_version": 1,
  "version": "custom.1",
  "verified_at": "2026-12-20",
  "coverage": [{
    "provider": "Example",
    "status": "partial",
    "detail": "Documentation example only",
    "source_url": "https://example.com/official-network-list"
  }],
  "networks": [{
    "provider": "Example",
    "category": "cdn",
    "source_url": "https://example.com/official-network-list",
    "verified_at": "2026-12-20",
    "scope": "edge",
    "cidrs": ["192.0.2.0/24"]
  }]
}
```

加载器拒绝未知字段/类别/scope、重复 JSON key、非法或非规范 CIDR、重复分类记录、缺失来源或日期、相互矛盾的 coverage、尾随 JSON 和超过 16 MiB/250,000 条的文件。IPv6 使用标准压缩形式；主机地址需显式写成 /32 或 /128。IPv4-mapped IPv6 查询会归一为 IPv4，但数据库不接受 mapped 前缀。不同提供商或不同 scope 的范围重叠是合法的，查询按最长前缀优先保留全部匹配。

命令行提供快照导出、检查与更新：

```sh
origin-ip-finder networks export --output providers.json
origin-ip-finder networks update --output providers.json
origin-ip-finder networks info --db providers.json
origin-ip-finder networks lookup --ip 104.16.0.1 --db providers.json
origin-ip-finder scan -d app.example.com --networks providers.json
```

`networks export` 导出程序内嵌快照；`networks update` 默认通过 HTTPS 下载本仓库 `main` 分支的已核实快照，也可用 `--url HTTPS_URL` 指定自己维护的快照。更新在完整下载和 `Parse` 校验后写入临时文件，同步、关闭后再替换目标文件。目标文件已存在时，会与其核实日期比较并拒绝较旧快照；目标文件不存在时，不与内嵌版本比较日期。下载或校验失败会保留原文件，已有文件损坏时也会拒绝覆盖。内嵌数据不会改变，后续扫描必须用 `--networks` 指定更新后的文件。

本版未提供厂商 feeds 自动刷新器。维护仓库中的新快照时，应完整读取官方 feed，核对其适用产品与方向，按原有筛选规则生成候选文件，更新真实核实日期，然后使用 `Parse` 完整校验。请求失败、结构变化或出现空列表时保留原数据；不要直接把下载流覆盖到生产文件。原始源站放行列表仍应按其厂商维护要求使用，本库不是防火墙规则生成器。

## 更完整的厂商清单与识别策略

本库的12个产品/供应商条目不等于12家独立CDN/WAF厂商，更不代表全球覆盖率。2026-12-21补充核实了国内官方逐IP归属查询、CNAME及响应指纹等渠道，国内外厂商清单、强弱证据边界和当前实现状态见[detection.md](detection.md)。新增调查结果未直接扩充本快照，现有17,681条分类记录及其核实日期保持不变。
