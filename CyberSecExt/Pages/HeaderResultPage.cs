using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Commands;
using CyberSecExt.Models;

namespace CyberSecExt.Pages;

internal sealed partial class HeaderResultPage : ContentPage
{
    private static readonly Regex _domainRegex = new(@"@([\w.\-]+)", RegexOptions.Compiled);
    private readonly string _rawHeaders;
    private readonly EmailHeaderResult? _data;

    public HeaderResultPage(string rawHeaders, EmailHeaderResult? data)
    {
        _rawHeaders = rawHeaders;
        _data = data;
        Icon = new IconInfo("");
        Title = "Email Header Analysis";
        Name = "Email Header Analyzer";
    }

    public override IContent[] GetContent()
    {
        if (_data == null)
            return [new MarkdownContent("## No data\n\nNot yet analyzed.")];

        if (_data.Error != null)
            return [new MarkdownContent($"## Error\n\n```\n{_data.Error}\n```")];

        return [new MarkdownContent(BuildMarkdown(_data))];
    }

    public override ICommandContextItem[] Commands =>
        _data == null || _data.Error != null ? [] :
        [
            new CommandContextItem(new NamedCopyCommand(BuildTechnicalReport(_data), "Copy — Technical")),
            new CommandContextItem(new NamedCopyCommand(BuildUserSummary(_data), "Copy — User Summary")),
        ];

    private static string ScoreEmoji(int score) => score switch { <= 25 => "🟢", <= 75 => "🟡", _ => "🔴" };
    private static string AuthEmoji(string result) => result switch { "pass" => "✅", "fail" or "hardfail" => "❌", _ => "⚠️" };

    private static string BuildMarkdown(EmailHeaderResult d)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Email Header Analysis");
        sb.AppendLine();

        // Origin
        sb.AppendLine("## Origin");
        if (d.OriginIp != null)
        {
            sb.Append(CultureInfo.InvariantCulture, $"**Origin IP:** `{d.OriginIp}`");
            if (d.IpReputations.TryGetValue(d.OriginIp, out var rep) && rep != null)
                sb.Append(CultureInfo.InvariantCulture, $" — {ScoreEmoji(rep.AbuseConfidenceScore)} {rep.AbuseConfidenceScore}/100 · {rep.Isp} · {rep.CountryCode}");
            sb.AppendLine();
        }
        else
        {
            sb.AppendLine("_Origin IP not found — all hops appear to be internal._");
        }

        // Relay chain
        sb.AppendLine();
        sb.AppendLine("## Relay Chain");
        if (d.RelayHops.Count == 0)
        {
            sb.AppendLine("_No Received: headers found._");
        }
        else
        {
            sb.AppendLine("| Hop | IP | Host | Reputation |");
            sb.AppendLine("|---|---|---|---|");
            for (var i = 0; i < d.RelayHops.Count; i++)
            {
                var hop = d.RelayHops[i];
                var label = i == 0 ? "1 (origin)" : (i + 1).ToString(CultureInfo.InvariantCulture);
                var ipCell = hop.Ip != null ? $"`{hop.Ip}`" : "—";
                string repCell;
                if (hop.IsPrivate)
                    repCell = "_private_";
                else if (hop.Ip != null && d.IpReputations.TryGetValue(hop.Ip, out var rep) && rep != null)
                    repCell = $"{ScoreEmoji(rep.AbuseConfidenceScore)} {rep.AbuseConfidenceScore}/100";
                else
                    repCell = "—";
                sb.AppendLine(CultureInfo.InvariantCulture, $"| {label} | {ipCell} | `{hop.FromHost}` | {repCell} |");
            }
        }

        // Authentication
        sb.AppendLine();
        sb.AppendLine("## Authentication Results");
        if (d.AuthResults.Count == 0)
        {
            sb.AppendLine("_No Authentication-Results header found._");
        }
        else
        {
            foreach (var auth in d.AuthResults)
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **{auth.Protocol.ToUpperInvariant()}:** {AuthEmoji(auth.Result)} `{auth.Result}`");
        }

        // Sender
        sb.AppendLine();
        sb.AppendLine("## Sender");
        if (!string.IsNullOrEmpty(d.From))
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **From:** `{d.From}`");
        if (d.ReplyTo != null)
        {
            if (d.HasSenderMismatch && ExtractDomainDisplay(d.ReplyTo) != ExtractDomainDisplay(d.From))
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **Reply-To:** ⚠️ `{d.ReplyTo}` _(domain mismatch!)_");
            else
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **Reply-To:** `{d.ReplyTo}`");
        }
        if (d.ReturnPath != null)
        {
            if (d.HasSenderMismatch && ExtractDomainDisplay(d.ReturnPath) != ExtractDomainDisplay(d.From))
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **Return-Path:** ⚠️ `{d.ReturnPath}` _(domain mismatch!)_");
            else
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **Return-Path:** `{d.ReturnPath}`");
        }
        if (d.HasSenderMismatch)
        {
            sb.AppendLine();
            sb.AppendLine("> ⚠️ **Sender mismatch detected** — Reply-To or Return-Path domain differs from the From address. This is a common phishing indicator.");
        }

        sb.AppendLine();
        sb.AppendLine("---");
        sb.AppendLine("_Sources: RFC 2822 parsing · AbuseIPDB (reputation)_");
        return sb.ToString();
    }

    private static string BuildTechnicalReport(EmailHeaderResult d)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Email Header Analysis");
        sb.AppendLine("=====================");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"Origin IP     : {d.OriginIp ?? "not found"}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"From          : {d.From}");
        if (d.ReplyTo != null)    sb.AppendLine(CultureInfo.InvariantCulture, $"Reply-To      : {d.ReplyTo}");
        if (d.ReturnPath != null) sb.AppendLine(CultureInfo.InvariantCulture, $"Return-Path   : {d.ReturnPath}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Sender Mismatch: {d.HasSenderMismatch}");
        sb.AppendLine();
        sb.AppendLine("Authentication");
        sb.AppendLine("--------------");
        if (d.AuthResults.Count == 0)
            sb.AppendLine("No Authentication-Results header found");
        else
            foreach (var a in d.AuthResults)
                sb.AppendLine(CultureInfo.InvariantCulture, $"  {a.Protocol.ToUpperInvariant(),-6} : {a.Result}");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"Relay Chain ({d.RelayHops.Count} hop(s))");
        sb.AppendLine("----------------------------");
        for (var i = 0; i < d.RelayHops.Count; i++)
        {
            var hop = d.RelayHops[i];
            var rep = hop.Ip != null && d.IpReputations.TryGetValue(hop.Ip, out var r) ? r : null;
            var repStr = hop.IsPrivate ? "private" : rep != null ? $"Score {rep.AbuseConfidenceScore}/100 | {rep.Isp} | {rep.CountryName}" : "no data";
            sb.AppendLine(CultureInfo.InvariantCulture, $"  Hop {i + 1,2} : IP={hop.Ip ?? "—",-16} Host={hop.FromHost,-30} [{repStr}]");
        }
        sb.AppendLine();
        sb.AppendLine("Generated by CyberSec Extension | Sources: RFC 2822, AbuseIPDB");
        return sb.ToString();
    }

    private static string BuildUserSummary(EmailHeaderResult d)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Email Security Analysis");
        sb.AppendLine();
        sb.AppendLine("We have analyzed the email headers you provided.");
        sb.AppendLine();
        if (d.OriginIp != null)
        {
            sb.Append(CultureInfo.InvariantCulture, $"The email appears to have originated from IP address {d.OriginIp}");
            if (d.IpReputations.TryGetValue(d.OriginIp, out var rep) && rep != null)
                sb.Append(CultureInfo.InvariantCulture, $" ({rep.Isp}, {rep.CountryName}, abuse score: {rep.AbuseConfidenceScore}/100)");
            sb.AppendLine(".");
        }
        sb.AppendLine();
        if (d.AuthResults.Count > 0)
        {
            sb.AppendLine("Authentication checks:");
            foreach (var a in d.AuthResults)
                sb.AppendLine(CultureInfo.InvariantCulture, $"  - {a.Protocol.ToUpperInvariant()}: {a.Result}");
            sb.AppendLine();
        }
        if (d.HasSenderMismatch)
        {
            sb.AppendLine("⚠️ WARNING: The sender addresses are inconsistent. The From address does not match the Reply-To or Return-Path address. This is a common sign of a phishing attempt — replies may go to a different address than where the email claims to be from.");
            sb.AppendLine();
        }
        else
        {
            sb.AppendLine("No sender address mismatch was detected.");
            sb.AppendLine();
        }
        var suspicious = 0;
        foreach (var (_, rep) in d.IpReputations)
            if (rep != null && rep.AbuseConfidenceScore > 25) suspicious++;
        if (d.IpReputations.Count > 0)
        {
            if (suspicious > 0)
                sb.AppendLine(CultureInfo.InvariantCulture, $"⚠️ {suspicious} of the relay IP(s) have been flagged as potentially suspicious by AbuseIPDB.");
            else
                sb.AppendLine(CultureInfo.InvariantCulture, $"✅ All {d.IpReputations.Count} relay IP(s) appear clean.");
            sb.AppendLine();
        }
        sb.AppendLine("If you have questions, please contact the IT Security team.");
        return sb.ToString();
    }

    private static string? ExtractDomainDisplay(string? header)
    {
        if (string.IsNullOrEmpty(header)) return null;
        var m = _domainRegex.Match(header);
        return m.Success ? m.Groups[1].Value.ToLowerInvariant() : null;
    }
}
