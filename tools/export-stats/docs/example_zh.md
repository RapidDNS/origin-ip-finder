# export-stats v0.1.0 示例报告里，两个 6 是怎么算出来的？

[English](example.md) · [返回使用说明](../README_zh.md)

截图来自 [export-stats v0.1.0 的 Windows x64 历史版本](https://github.com/RapidDNS/origin-ip-finder/releases/tag/export-stats-v0.1.0)。当时我在 Windows Terminal 的命令提示符里跑了[自带的 CSV 文件](../../../internal/exportstats/testdata/example.csv)。[当前的内部包](../../../internal/exportstats/README_zh.md)不再有独立程序，主程序现在提供 `origin-ip-finder export-stats` 子命令，输出同样的统计摘要后会默认继续探测导出文件中的主机名。

```bat
export-stats.exe --version
export-stats.exe --root example.com testdata\example.csv
```

文件里一共 11 行数据。1 行是受限提示，1 行不在这个根域下，还有 1 行地址写错了。剩下 8 行，去掉 2 行重复的，刚好是 **6 条不同的记录**。

![Windows Terminal 里显示 11 行输入，8 行有效，去重后 6 条](export-stats-v0.1.0-example-terminal.png)

## 报告里还有个 6

打开控制台最后显示的目录，点开 `report.html`。看右边的 **Record dates**，日期有效的也是 6 行。这两个 6 算的是同一批数据吗？

再翻一下 CSV 就清楚了。还是刚才那 8 行，有 1 行没填日期，另 1 行日期写错了。去掉这两行，剩下 6 行，里面还包括那 2 行重复的。反过来，只按记录去重，刚才日期有问题的两行都还在。

![同一次运行生成的 HTML 报告，6 行日期有效，1 行缺失，1 行无效](export-stats-v0.1.0-example-report.png)

再看 IP 数。同一个 IPv6 地址写了两种形式，只算 1 个。加上另一个 IPv4 地址，一共是 **2 个 IP**。按名字算，根域和通配符单列，剩下 **3 个子域名**。这几个数都是从 CSV 里统计出来的。程序全程没有发出 HTTP 或 HTTPS 请求。
