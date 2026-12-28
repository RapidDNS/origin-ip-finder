# Reading the export-stats v0.1.0 sample report

[中文示例](example_zh.md) · [Back to the guide](../README.md)

These screenshots show the archived [Windows x64 release of export-stats v0.1.0](https://github.com/RapidDNS/origin-ip-finder/releases/tag/export-stats-v0.1.0). I ran the [bundled sample](../../../internal/exportstats/testdata/example.csv) in Windows Terminal using the Command Prompt profile. The [current package](../../../internal/exportstats/README.md) has no standalone binary; the main program now provides `origin-ip-finder export-stats`, which prints the same summary and then probes the exported hostnames by default.

```bat
export-stats.exe --version
export-stats.exe --root example.com testdata\example.csv
```

The file has 11 data rows. One is a restricted entry, one is outside the selected domain and one has an invalid address. Of the 8 remaining rows, 2 are repeats. That leaves **6 distinct records**.

![Windows Terminal showing 11 input rows, 8 accepted rows and 6 distinct records](export-stats-v0.1.0-example-terminal.png)

## Why does the report show 6 twice?

Open `report.html` in the directory printed by the console. Under **Record dates**, **Valid** is also 6. That count includes both repeats. Of the 8 accepted rows, one has a missing date and another has an invalid date. Both still count toward the distinct records.

![HTML report from the same run, with 6 valid dates, 1 missing date and 1 invalid date](export-stats-v0.1.0-example-report.png)

The same IPv6 address appears in two forms and counts once. Together with the IPv4 address, that makes **2 distinct IPs**. The report counts **3 subdomains**, with the root and the wildcard listed separately. Those counts come entirely from the CSV. The program made no HTTP or HTTPS requests.
