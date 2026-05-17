using System.Globalization;
using System.Text;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Commands;
using CyberSecExt.Models;

namespace CyberSecExt.Pages;

internal sealed partial class IpResultPage : ContentPage
{
    private readonly string _ip;
    private readonly AbuseIpDbData? _data;
    private readonly string? _ptr;
    private readonly bool _missingKey;

    public IpResultPage(string ip, AbuseIpDbData? data, string? ptr, bool missingKey)
    {
        _ip = ip;
        _data = data;
        _ptr = ptr;
        _missingKey = missingKey;
        Icon = new IconInfo("");
        Title = $"IP: {ip}";
        Name = "IP Lookup";
    }

    public override IContent[] GetContent()
    {
        if (_missingKey)
            return [new MarkdownContent("## ⚠️ AbuseIPDB Key Not Configured\n\nGo to **Settings** (gear icon) to add your AbuseIPDB API key.\n\nGet a free key at [abuseipdb.com](https://www.abuseipdb.com).")];

        if (_data == null)
            return [new MarkdownContent($"## No data for `{_ip}`\n\nAbuseIPDB returned no results. The IP may be private or the request timed out.")];

        return [new MarkdownContent(BuildMarkdown(_data, _ptr))];
    }

    public override ICommandContextItem[] Commands =>
        _data == null ? [] :
        [
            new CommandContextItem(new NamedCopyCommand(BuildTechnicalReport(_data, _ptr), "Copy — Technical")),
            new CommandContextItem(new NamedCopyCommand(BuildUserSummary(_data), "Copy — User Summary")),
        ];

    private static string ScoreEmoji(int score) => score switch
    {
        <= 25 => "🟢",
        <= 75 => "🟡",
        _ => "🔴",
    };

    private static string BuildMarkdown(AbuseIpDbData d, string? ptr)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"# {ScoreEmoji(d.AbuseConfidenceScore)} {d.IpAddress}");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"**Abuse Confidence Score:** {d.AbuseConfidenceScore}/100");
        sb.AppendLine();
        sb.AppendLine("## Geolocation & Network");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Country:** 🌍 {d.CountryCode} — {d.CountryName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **ISP:** {d.Isp}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Domain:** {d.Domain}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Usage Type:** {d.UsageType}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **IP Version:** IPv{d.IpVersion}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **TOR Exit Node:** {(d.IsTor ? "Yes" : "No")}");
        if (ptr != null)
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **PTR:** `{ptr}`");
        if (d.Hostnames.Count > 0)
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Hostnames:** {string.Join(", ", d.Hostnames)}");
        sb.AppendLine();
        sb.AppendLine("## Reputation");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Score:** {ScoreEmoji(d.AbuseConfidenceScore)} {d.AbuseConfidenceScore}/100");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Total Reports (90 days):** {d.TotalReports}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Distinct Reporters:** {d.NumDistinctUsers}");
        if (d.LastReportedAt != null)
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Last Reported:** {d.LastReportedAt}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Whitelisted:** {(d.IsWhitelisted == true ? "Yes" : "No")}");
        sb.AppendLine();
        if (d.Reports.Count > 0)
        {
            sb.AppendLine("## Recent Reports");
            foreach (var r in d.Reports)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"**{r.ReportedAt}** — Reported by {r.ReporterCountryName} ({r.ReporterCountryCode})");
                if (!string.IsNullOrWhiteSpace(r.Comment))
                    sb.AppendLine(CultureInfo.InvariantCulture, $"> {r.Comment}");
                sb.AppendLine();
            }
        }
        sb.AppendLine("---");
        sb.AppendLine("_Source: AbuseIPDB_");
        return sb.ToString();
    }

    private static string BuildTechnicalReport(AbuseIpDbData d, string? ptr)
    {
        var sb = new StringBuilder();
        sb.AppendLine("IP Reputation Report");
        sb.AppendLine("====================");
        sb.AppendLine(CultureInfo.InvariantCulture, $"IP Address    : {d.IpAddress}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Version       : IPv{d.IpVersion}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Public        : {d.IsPublic}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Whitelisted   : {d.IsWhitelisted}");
        sb.AppendLine();
        sb.AppendLine("Geolocation");
        sb.AppendLine("-----------");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Country       : {d.CountryName} ({d.CountryCode})");
        sb.AppendLine(CultureInfo.InvariantCulture, $"ISP           : {d.Isp}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Domain        : {d.Domain}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Usage Type    : {d.UsageType}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"TOR Exit Node : {d.IsTor}");
        if (ptr != null)
            sb.AppendLine(CultureInfo.InvariantCulture, $"PTR           : {ptr}");
        if (d.Hostnames.Count > 0)
            sb.AppendLine(CultureInfo.InvariantCulture, $"Hostnames     : {string.Join(", ", d.Hostnames)}");
        sb.AppendLine();
        sb.AppendLine("Reputation (AbuseIPDB)");
        sb.AppendLine("----------------------");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Score         : {d.AbuseConfidenceScore}/100");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Total Reports : {d.TotalReports} (last 90 days)");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Reporters     : {d.NumDistinctUsers} distinct users");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Last Reported : {d.LastReportedAt ?? "Never"}");
        if (d.Reports.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Recent Reports");
            sb.AppendLine("--------------");
            foreach (var r in d.Reports)
                sb.AppendLine(CultureInfo.InvariantCulture, $"[{r.ReportedAt}] {r.ReporterCountryName} — {r.Comment}");
        }
        sb.AppendLine();
        sb.AppendLine("Generated by CyberSec Extension | Source: AbuseIPDB");
        return sb.ToString();
    }

    private static string BuildUserSummary(AbuseIpDbData d)
    {
        var risk = d.AbuseConfidenceScore switch { <= 25 => "LOW", <= 75 => "MODERATE", _ => "HIGH" };
        var sb = new StringBuilder();
        sb.AppendLine("Security Notice — IP Address Review");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"We have investigated the IP address {d.IpAddress}.");
        sb.AppendLine();
        sb.AppendLine("Here is what we found:");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- This IP address is located in {d.CountryName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- It belongs to {d.Isp} ({d.UsageType})");
        if (d.TotalReports > 0)
            sb.AppendLine(CultureInfo.InvariantCulture, $"- It has been reported as suspicious by {d.NumDistinctUsers} security researcher(s), {d.TotalReports} time(s) in the last 90 days");
        else
            sb.AppendLine("- It has not been reported for suspicious activity recently");
        if (d.IsTor) sb.AppendLine("- This IP is a known TOR exit node");
        sb.AppendLine(CultureInfo.InvariantCulture, $"- Risk level: {risk} ({d.AbuseConfidenceScore}/100)");
        sb.AppendLine();
        sb.AppendLine(risk == "HIGH"
            ? "Recommendation: We recommend blocking this IP address and reviewing any connections from it."
            : risk == "MODERATE"
                ? "Recommendation: Monitor connections from this IP address closely."
                : "Recommendation: No immediate action required.");
        sb.AppendLine();
        sb.AppendLine("If you have questions, please contact the IT Security team.");
        return sb.ToString();
    }
}
