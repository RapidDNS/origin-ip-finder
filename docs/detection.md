# CDN and WAF detection: evidence and coverage

Updated 2026-12-21 for v0.2.0. [中文说明](detection_zh.md).

The program combines scoped IP ranges, selected response headers and exact content comparison. These answer different questions: who operates an address, whether a response shows proxy evidence, and whether an endpoint serves the same content. None independently establishes that a WAF policy is enabled.

## Are 12 entries enough?

No. The bundled snapshot has **12 products/providers**, not 12 independent CDN/WAF companies:

| Evidence scope | Count | Products/providers |
| --- | ---: | --- |
| Published visitor-facing edge ranges | 3 | Cloudflare, CloudFront, Azure Front Door |
| Conservatively treated as origin-egress ranges | 5 | Fastly, Bunny, Gcore, Imperva, Sucuri |
| Ordinary cloud ownership only | 4 | AWS, Azure, Google Cloud, Oracle Cloud |

The 17,681 prefix records include overlap and ordinary cloud infrastructure. This is not a coverage percentage. No verified mainland-China provider edge ranges are bundled. Header rules are a separate evidence layer; adding one does not increase the CIDR coverage count.

## Implemented evidence

Each HTTP/HTTPS check records the actual connection IP, selected final/redirect headers, TLS outcome, status, complete-body length/hash, comparison references and network provenance. Headers and address ranges are assessed separately from content matching.

| Proxy state | What it establishes |
| --- | --- |
| `corroborated_proxy` | Published edge range and same-provider headers agree. Strong evidence of a proxy endpoint, not WAF policy enforcement. |
| `known_proxy_network` | Published edge-range ownership. Headers may be missing or point elsewhere; inspect the separate signals. |
| `probable_proxy` | A documented provider header combination suggests a proxy. Headers can be copied or forwarded. |
| `proxy_hint` | A provider-specific or recognizable response clue needs independent verification. |
| `unknown` | Insufficient evidence. Never interpreted as “no CDN/WAF.” |

Confidence labels are rule descriptions, not calibrated probabilities. A cloud range alone is not a CDN classification. Origin-egress ranges remain distinct from visitor-facing ranges. Generic `Server`, `Via`, `Age` or `X-Cache` values alone do not select a vendor. Missing headers do not prove a direct origin connection.

Header rules currently cover limited signals for Cloudflare, CloudFront, Azure Front Door, Fastly, Alibaba Cloud CDN, Tencent Cloud CDN, Huawei Cloud CDN and Volcengine CDN. See [exact rules, official sources and logging behavior](output.md). They do not cover every product, region or deployment of these providers.

## Mainland-China providers: inventory and gaps

The APIs below are research and integration options, **not implemented adapters**. API errors, insufficient permissions, throttling and timeouts must remain unknown rather than negative ownership results.

| Provider/product | Verified channel and current boundary |
| --- | --- |
| Alibaba Cloud CDN / ESA / WAF | [CDN DescribeIpInfo](https://help.aliyun.com/en/cdn/developer-reference/api-cdn-2018-05-10-describeipinfo). Limited CDN response-header rules implemented. A CDN lookup does not cover all ESA/WAF deployments. |
| Tencent Cloud CDN / EdgeOne / WAF | [CDN DescribeCdnIp](https://proxy-hk.tencentcloud.com/document/api/228/33597); EdgeOne has a separate DescribeIPRegion API. Limited CDN header rules implemented. Product scopes must remain separate. |
| Huawei Cloud CDN / WAF | [ShowIpInfo](https://support.huaweicloud.com/intl/zh-cn/api-cdn/ShowIpInfo.html). Limited CDN header clue implemented. CDN ownership does not establish WAF configuration. |
| Volcengine CDN / WAF | [IP information API documentation](https://docs.volcengine.com/docs/video-on-demand/describe-ip-info?lang=en); service/version/permissions need validation before integration. Limited CDN header clue implemented. |
| Baidu Cloud CDN / Yunjiasu | [CDN tools](https://intl.cloud.baidu.com/zh/doc/CDN/s/Kjwvyeafn-intl). No verified comprehensive edge list bundled. |
| Wangsu / CDNetworks | [Product site](https://www.wangsu.com/). Product-specific address evidence still needed. |
| Qiniu | [Origin connection guidance](https://developer.qiniu.com/fusion/kb/4064/understanding-and-setting-up-the-way-back-to-the-source-host). Support-provided origin ranges cannot be assumed to cover visitor-facing edges. |
| Upyun | [Service configuration](https://help.upyun.com/knowledge-base/service-configuration/). No complete verified edge inventory bundled. |
| UCloud UCDN | [CNAME configuration](https://docs.ucloud.cn/ucdn/quick/cname). This is a routing clue, not proof that every UCloud address is a CDN. |
| BaishanCloud | [Product site](https://www.baishan.com/). No verified global edge list bundled. |

## International providers

Cloudflare, CloudFront, Azure Front Door, Fastly, Bunny, Gcore, Imperva and Sucuri have scoped CIDR evidence as described above. Regional, partner and BYOIP deployments can remain outside those sources.

| Additional product | Boundary |
| --- | --- |
| Akamai / App & API Protector | [Product deployment information](https://www.akamai.com/products/app-and-api-protector); no verified complete edge inventory bundled. |
| Google Cloud CDN / Cloud Armor | Only ordinary Google Cloud ranges are bundled. [Cloud Armor integrates with load balancing](https://docs.cloud.google.com/armor/docs/integrating-cloud-armor); GCP address ownership is not proof of protection. |
| F5 Distributed Cloud WAF | [Deployment documentation](https://docs.f5.com/distributed-cloud/how-to/app-security/web-app-firewall/). Not yet covered by verified product-specific rules. |
| CDN77 | [Product information](https://www.cdn77.com/products/content-delivery-network-services). Third-party ASN lists are not imported as verified edge ranges. |

Oracle Cloud ranges provide ordinary cloud attribution only. See [network sources](networks.md) for the actual bundled data and its direction.

## What would improve accuracy next?

1. Official per-IP product APIs, retaining query time, product scope and failure states.
2. Complete CNAME chains with DNS-label-boundary rules. Flattening and white-label deployments mean absent CNAMEs are inconclusive.
3. Account-side configuration and request logs for assets you manage. These can establish WAF associations that public IPs cannot.
4. A labeled, authorized evaluation set spanning regions, IPv4/IPv6, BYOIP and chained proxies. Measure false positives, recall and unknown results separately, with a time-based holdout.

ASN/RDAP/PTR can add ownership context, but must not turn an entire mixed-use cloud network into a CDN. Multiple tools using the same list do not count as independent corroboration. Public response fingerprints can be removed, forged or preserved by another proxy.

Provider APIs, CNAME fingerprints, RDAP/ASN enrichment and multi-location probing are not implemented in v0.2.0. No accuracy or coverage percentage is claimed.
