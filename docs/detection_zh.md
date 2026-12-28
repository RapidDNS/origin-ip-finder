# CDN / 云 WAF 识别：覆盖清单与准确性

更新：2026-12-21。v0.2.0 新增响应头证据、差异比较、实时彩色输出和 JSONL 日志。本文区分已实现能力、已核实的补充渠道和后续计划。文档中的厂商名单不是程序已支持名单，也不是完整市场排名。

## 12 个够不够，能保证准确吗？

不够覆盖国内外主流部署，也不能保证 100% 准确。当前数据库中的 12 个供应商/产品实际上是：

| 当前数据用途 | 数量 | 名单 |
| --- | ---: | --- |
| 有访客入口范围证据 | 3 | Cloudflare、CloudFront、Azure Front Door |
| 保守按回源出口范围收录 | 5 | Fastly、Bunny、Gcore、Imperva、Sucuri |
| 仅普通云归属 | 4 | AWS、Azure、Google Cloud、Oracle Cloud |

AWS 与 CloudFront、Azure 与 Front Door 又属于同一厂商，所以不能把 12 个产品条目宣传成 12 家独立 CDN/WAF 厂商。17,681 条记录包含普通云范围及重叠，不代表 CDN 覆盖率。国内厂商目前没有已导入的入口网段；旧文档中 `gap` 只是明确列出缺口。

还需区分三个问题：地址属于谁、当前请求经过哪种代理、站点是否启用了 WAF 策略。一个答案不能替代另外两个。例如 [AWS WAF 可关联 API Gateway 等资源](https://docs.aws.amazon.com/waf/latest/APIReference/API_AssociateWebACL.html)，[Azure WAF 可部署于 Front Door 或 Application Gateway](https://learn.microsoft.com/en-us/azure/web-application-firewall/overview)，[Cloud Armor 的策略关联负载均衡服务](https://docs.cloud.google.com/armor/docs/security-policy-overview)。没有独立“WAF IP”也可能存在 WAF；命中云厂商地址也不能证明已经开启 WAF。

## 更准确的方法

以下列出多种证据渠道。v0.2.0 已实现 CIDR 与有限响应头证据结合；完整 CNAME、厂商归属 API、ASN/RDAP 和多地点观察仍未接入。

| 方法 | 能说明什么 | 不能说明什么 / 使用边界 |
| --- | --- | --- |
| 官方逐 IP 归属 API | 某地址当前是否属于该产品节点；特别适合国内厂商 | 需要相应账号权限、限流和可能的费用；阴性只针对该产品，不能推出不是其他 CDN |
| 完整 CNAME 链 | 域名是否指向厂商调度域名 | 根域扁平化、直接 A/AAAA、白标和多层代理可能隐藏链；缺少 CNAME 不等于没有 CDN |
| 官方入口 CIDR + 更新日期 | 地址命中有明确产品范围的公开入口集合 | BYOIP、租用节点、产品/地区差异和数据过期会遗漏；回源范围不能当入口范围 |
| HTTP 响应头、Cookie、错误页指纹 | 请求可能经过某产品；如 [Cloudflare 的 Cf-Ray](https://developers.cloudflare.com/fundamentals/reference/http-headers/) | 可能被移除、伪造或由后端保留；单个 Server / Via / X-Cache 不能确定厂商或 WAF 状态 |
| ASN、RDAP、PTR | 网络归属及复核线索 | 同一 ASN 可同时承载云主机、CDN 和客户服务，不作为 CDN 的独立决定证据 |
| 多时间 / 多地点 DNS 与正常请求观察 | 揭示地域调度、IPv4/IPv6 差异及变化 | 无法据此证明任何地域都不存在代理，也不能简单把多 IP 当 CDN |
| 自有资产的云控制台配置、策略关联和日志 | 在相应账号和时间范围内直接核对 CDN/WAF 配置 | 这是授权管理数据，不是对任意第三方站点都可用的公开证据 |

CNAME 规则须按 DNS 标签边界匹配，保留每一跳和最终 A/AAAA，不能用任意子串判断厂商。官方文档里的一个后缀示例也不等于厂商完整后缀列表。第三方 [cdncheck](https://github.com/projectdiscovery/cdncheck) 可作为规则线索和交叉核对工具，但新增规则仍须追溯来源与许可；多个工具若引用同一份名单，不算独立证据。

**证据必须绑定到具体连接。** 当前域名经过 Cloudflare，不代表所有历史 IP 都是 Cloudflare；当前 DNS 的 CNAME 不能直接转移为某个旧 IP 的身份。应分别保存当前基线与历史候选的 `(hostname, connection_ip, port, observed_at)`、数据来源、scope、DNS 链和响应信号。当前记录能说明现在的使用情况，不能自动推断历史日期的部署。

输出建议分开表达 `provider_evidence`、`proxy_evidence`、`waf_state`、`content_match`；证据不足时保留 `unknown`，冲突时给出冲突来源。高/中/低可信度是规则解释，未经校准不能伪装成“99% 准确”。内容精确相同仍只是站点关联证据，后面也可能是另一层反向代理。

## 国内：已核实的调查与接入方向

下表中的厂商归属 API 均尚未接入。v0.2.0 已加入阿里云、腾讯云、华为云和火山引擎的有限响应头线索；响应头覆盖不等于完整产品识别。除表中明确说已核实的渠道外，不承诺存在全局公开 CIDR；产品官网只证明产品存在，不证明任何具体 IP。

| 厂商 / 产品 | 核实到的渠道与边界 |
| --- | --- |
| 阿里云 CDN / ESA / WAF | [DescribeIpInfo](https://help.aliyun.com/en/cdn/developer-reference/api-cdn-2018-05-10-describeipinfo) 查询阿里云 CDN 节点归属，[官方 API 目录](https://api.aliyun.com/product/Cdn)可交叉核对。CDN 的答案不能覆盖 ESA/WAF；WAF 的账号内范围和[新增回源段公告](https://www.alibabacloud.com/help/tc/waf/web-application-firewall-3-0/product-overview/new-back-to-origin-cidr-blocks-added)不能当全量入口列表。 |
| 腾讯云 CDN / EdgeOne / WAF | CDN 的 [DescribeCdnIp](https://proxy-hk.tencentcloud.com/document/api/228/33597) 与 EdgeOne 的 [DescribeIPRegion](https://main.qcloudimg.com/raw/document/intl/product/pdf/tencent-cloud_1145_47119_en.pdf) 是不同产品的归属查询；后者见接口文档对应章节。必须分别适配，不能把 CDN 查询阴性当成排除 EdgeOne/WAF。 |
| 华为云 CDN / WAF | [ShowIpInfo](https://support.huaweicloud.com/intl/zh-cn/api-cdn/ShowIpInfo.html) 和[控制台节点查询](https://support.huaweicloud.com/usermanual-cdn/cdn_01_0014.html)支持查询 CDN 归属。CDN 结果不等同于 WAF 配置状态。 |
| 火山引擎 CDN / WAF | [DescribeIpInfo](https://docs.volcengine.com/docs/video-on-demand/describe-ip-info?lang=en) 文档说明 IP 归属查询，集成前需确认账号、服务入口和 API 版本。另有 [CNAME 调度说明](https://docs.volcengine.com/docs/information-delivery-network/connect-the-site-tothe-information-delivery-network?lang=zh)和 [WAF CNAME 接入](https://docs.volcengine.com/docs/web-application-firewall/connect-waf-via-cname?lang=en)。 |
| 百度智能云 CDN / 云加速 | [CDN 工具文档](https://intl.cloud.baidu.com/zh/doc/CDN/s/Kjwvyeafn-intl)提供客户侧查询/列表渠道；不能假设其覆盖云加速的全部网络。 |
| 网宿 / CDNetworks | [厂商官网](https://www.wangsu.com/)确认产品背景；仍需产品级官方入口范围或账号内核对渠道。本次未取得可直接导入的完整清单。 |
| 七牛云 | [官方回源说明](https://developer.qiniu.com/fusion/kb/4064/understanding-and-setting-up-the-way-back-to-the-source-host)指向工单获取变化中的范围；不把回源段推成全局入口段。 |
| 又拍云 | [官方业务配置文档](https://help.upyun.com/knowledge-base/service-configuration/)涉及联系支持获取特定回源范围；仍有入口覆盖缺口。 |
| UCloud UCDN | [官方 CNAME 配置说明](https://docs.ucloud.cn/ucdn/quick/cname)提供调度关系线索。不能把整个 `ucloud.com.cn` 域下所有服务都认定为 CDN。 |
| 白山云 | [官网](https://www.baishan.com/)确认 CDN/边缘云产品；本次未取得可导入的官方全局入口 CIDR，需继续核实产品级数据。 |

优先适配阿里 CDN、腾讯 CDN/EdgeOne、华为 CDN、火山 CDN 的官方查询；API 错误、权限不足、超时和限流必须输出“查询失败/未知”，不能转成“不属于 CDN”。短期缓存须带查询时间和产品范围，凭据按厂商分离，不能复用 RapidDNS API key。

## 国外 / 国际网络：现有与缺口

这里按产品及国际网络讨论，不将“国外品牌”误写成“所有 IP 都在境外”。各地区、独立云和合作网络仍需单独核实。

| 厂商 / 产品 | 当前状态与补充方向 |
| --- | --- |
| Cloudflare CDN / WAF | 已有共享代理 CIDR；已加入 Cf-Ray 等响应信号。WAF 是否开启仍需配置/其他证据。 |
| Amazon CloudFront / AWS WAF | CloudFront 入口/回源范围已分开收录；AWS WAF 策略关联不能由普通 AWS IP 推出。 |
| Azure Front Door / Azure WAF | Frontend/Backend 已分开；Application Gateway 和具体 WAF 策略不能靠 Front Door 网段覆盖。 |
| Fastly | 当前仅按已核实来源标回源范围，已加入有限响应头线索，DNS 指纹仍未接入。 |
| Bunny | 当前收录回源 host 列表，不承诺完整访客入口覆盖。 |
| Gcore | 当前收录回源列表，不能扩大成整个 ASN 都是 CDN。 |
| Imperva | 当前 WAF 回源范围证据，不保证全球入口完整性。 |
| Sucuri | 当前官方回源放行范围，不保证所有产品/入口覆盖。 |
| Akamai / App & API Protector | [产品与混合部署](https://www.akamai.com/products/app-and-api-protector)已核实；尚无本项目验证的完整全球入口库。需产品级 DNS/响应规则及配置证据。 |
| Google Cloud CDN / Cloud Armor | 当前只有 Google Cloud 普通地址归属；[Cloud Armor 与负载均衡关系](https://docs.cloud.google.com/armor/docs/integrating-cloud-armor)须另行识别，不能把所有 GCP IP 标为 CDN/WAF。 |
| F5 Distributed Cloud WAF | [官方接入文档](https://docs.f5.com/distributed-cloud/how-to/app-security/web-app-firewall/)支持在不同位置的负载均衡器上关联 WAF；尚未收录，单一厂商 ASN 不足以覆盖。 |
| CDN77 | [官方 CDN 产品](https://www.cdn77.com/products/content-delivery-network-services)已核实；第三方 ASN 聚合名单不直接作为已验证入口库导入。 |

Oracle Cloud 当前仅为云地址归属背景，不列作已经支持的 CDN/WAF 产品。现有已收录范围的逐条来源、数量和方向见 [networks.md](networks.md)。

## 实现现状与优先顺序

v0.1.0 已有：官方 CIDR 匹配、scope 区分、固定 IP 的 Host/SNI 请求、完整正文比较、稳定基线和默认错误页过滤、未知状态、快照文件更新。v0.2.0 新增有限响应头指纹、与网段相互印证的代理结论、当前与历史请求的响应头差异、彩色控制台和逐事件 JSONL 日志。尚无厂商归属 API、完整 CNAME 指纹、多地点探测或经过样本校准的评分。网段快照仍为原来的 12 个产品/供应商条目。

后续优先顺序：

1. 在已保存的有限响应头和来源证据之外，补齐完整 DNS 链。
2. 接入国内官方归属查询，给出每厂商查询状态，并加入有官方依据的 CNAME 规则。
3. 合并独立证据，保留冲突及未知；继续独立判断正文关联和代理身份。
4. 按国内/国际、IPv4/IPv6、厂商、边缘/回源/普通云、BYOIP、串联代理建立授权样本集。用自有账号配置作真值，独立计算误报率、召回率和未知率；按时间留出新样本，避免只验证建库时见过的地址。

未完成这种实测前，不给出覆盖率或准确率百分比。扩大名单能提高覆盖机会，但修正范围语义、缩短数据滞后和减少错误推断同样重要。


## v0.2.0 如何看响应证据

`corroborated_proxy` 表示官方入口范围与同厂商响应头相互印证；`known_proxy_network` 只确认网段归属；`probable_proxy` 是响应头组合线索；`proxy_hint` 是较弱线索。这些状态都不证明站点已启用 WAF。普通 `Server: nginx`、`Via`、`X-Cache` 不会单独确定厂商。

控制台逐次打印连接 IP、状态码、正文长度和 SHA256、TLS 验证结果、选定响应头及差异。请求 ID 与缓存状态等变化单独标注。JSON 报告使用 schema 3（含 `history.source`，导出模式下另含 `export_stats`），逐事件日志默认为 `logs/scan-*.jsonl`。日志不保存 Cookie、Authorization 或响应正文；请求 URL 会保留，请不要在 `--path` 中放密钥。详细规则与官方来源见 [英文输出文档](output.md)。
