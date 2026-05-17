using System.Globalization;
using System.Text;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Commands;
using CyberSecExt.Models;

namespace CyberSecExt.Pages;

internal sealed partial class MxResultPage : ContentPage
{
    private readonly string _domain;
    private readonly MxLookupResult? _data;

    public MxResultPage(string domain, MxLookupResult? data)
    {
        _domain = domain;
        _data = data;
        Icon = new IconInfo("");
        Title = $"MX: {domain}";
        Name = "MX, SPF & DMARC Lookup";
    }

    public override IContent[] GetContent()
    {
        if (_data == null)
            return [new MarkdownContent($"## No data for `{_domain}`\n\nNot yet fetched.")];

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
    private static string DmarcEmoji(string? policy) => policy switch { "reject" => "🟢", "quarantine" => "🟡", _ => "🔴" };

    private string BuildMarkdown(MxLookupResult d)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"# MX & SPF — {_domain}");
        sb.AppendLine();
        sb.AppendLine("## MX Records");
        if (d.MxRecords.Count == 0)
        {
            sb.AppendLine("_No MX records found._");
        }
        else
        {
            sb.AppendLine("| Priority | Mail Server |");
            sb.AppendLine("|---|---|");
            foreach (var mx in d.MxRecords)
                sb.AppendLine(CultureInfo.InvariantCulture, $"| {mx.Priority} | `{mx.Value.TrimEnd('.')}` |");
        }
        sb.AppendLine();
        sb.AppendLine("## SPF Record");
        if (d.SpfRaw.Count == 0)
        {
            sb.AppendLine("_No SPF record found._");
        }
        else
        {
            foreach (var raw in d.SpfRaw)
                sb.AppendLine(CultureInfo.InvariantCulture, $"```\n{raw}\n```");
            if (d.SpfIncludes.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine(CultureInfo.InvariantCulture, $"**Expanded `include:` chain ({d.SpfIncludes.Count} domain(s)):** {string.Join(", ", d.SpfIncludes)}");
            }
            if (d.SpfIps.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine(CultureInfo.InvariantCulture, $"**Authorized IPs ({d.SpfIps.Count} total, including includes):**");
                foreach (var ip in d.SpfIps)
                    sb.AppendLine(CultureInfo.InvariantCulture, $"- `{ip}`");
            }
        }
        sb.AppendLine();
        sb.AppendLine("## DMARC");
        if (d.DmarcRaw == null)
        {
            sb.AppendLine("🔴 _No DMARC record found — domain has no email spoofing protection._");
        }
        else
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"```\n{d.DmarcRaw}\n```");
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Policy:** {DmarcEmoji(d.DmarcPolicy)} `{d.DmarcPolicy ?? "none"}`");
            if (d.DmarcSubPolicy != null)
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **Subdomain policy:** `{d.DmarcSubPolicy}`");
            if (d.DmarcRua != null)
                sb.AppendLine(CultureInfo.InvariantCulture, $"- **Aggregate reports (rua):** `{d.DmarcRua}`");
        }
        sb.AppendLine();
        if (d.IpReputations.Count > 0)
        {
            sb.AppendLine("## IP Reputation (AbuseIPDB)");
            sb.AppendLine("| IP | Score | ISP | Country | Usage |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var (ip, rep) in d.IpReputations)
            {
                if (rep == null)
                    sb.AppendLine(CultureInfo.InvariantCulture, $"| `{ip}` | — | — | — | — |");
                else
                    sb.AppendLine(CultureInfo.InvariantCulture, $"| `{ip}` | {ScoreEmoji(rep.AbuseConfidenceScore)} {rep.AbuseConfidenceScore}/100 | {rep.Isp} | 🌍 {rep.CountryCode} | {rep.UsageType} |");
            }
        }
        else
        {
            sb.AppendLine("> ⚠️ Add your AbuseIPDB key in Settings to enable IP reputation checks.");
        }
        sb.AppendLine();
        sb.AppendLine("---");
        sb.AppendLine("_Sources: Cloudflare DoH (MX + SPF) · AbuseIPDB (reputation)_");
        return sb.ToString();
    }

    private string BuildTechnicalReport(MxLookupResult d)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"MX & SPF Report — {_domain}");
        sb.AppendLine(new string('=', 40));
        sb.AppendLine();
        sb.AppendLine("MX Records");
        sb.AppendLine("----------");
        foreach (var mx in d.MxRecords)
            sb.AppendLine(CultureInfo.InvariantCulture, $"Priority {mx.Priority,3} : {mx.Value.TrimEnd('.')}");
        sb.AppendLine();
        sb.AppendLine("SPF Record");
        sb.AppendLine("----------");
        foreach (var raw in d.SpfRaw)
            sb.AppendLine(raw);
        if (d.SpfIncludes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"Expanded includes ({d.SpfIncludes.Count}): {string.Join(", ", d.SpfIncludes)}");
        }
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"Authorized IPs (SPF, {d.SpfIps.Count} total)");
        sb.AppendLine("--------------------");
        foreach (var ip in d.SpfIps)
            sb.AppendLine(CultureInfo.InvariantCulture, $"  {ip}");
        sb.AppendLine();
        sb.AppendLine("IP Reputation (AbuseIPDB)");
        sb.AppendLine("-------------------------");
        foreach (var (ip, rep) in d.IpReputations)
        {
            if (rep == null)
                sb.AppendLine(CultureInfo.InvariantCulture, $"  {ip,-40} : No data");
            else
                sb.AppendLine(CultureInfo.InvariantCulture, $"  {ip,-40} : Score {rep.AbuseConfidenceScore,3}/100 | {rep.Isp} | {rep.CountryName} | {rep.UsageType}");
        }
        sb.AppendLine();
        sb.AppendLine();
        sb.AppendLine("DMARC");
        sb.AppendLine("-----");
        if (d.DmarcRaw == null)
            sb.AppendLine("No DMARC record found");
        else
        {
            sb.AppendLine(d.DmarcRaw);
            sb.AppendLine(CultureInfo.InvariantCulture, $"Policy    : {d.DmarcPolicy ?? "none"}");
            if (d.DmarcSubPolicy != null)
                sb.AppendLine(CultureInfo.InvariantCulture, $"SubPolicy : {d.DmarcSubPolicy}");
            if (d.DmarcRua != null)
                sb.AppendLine(CultureInfo.InvariantCulture, $"Reports   : {d.DmarcRua}");
        }
        sb.AppendLine();
        sb.AppendLine("Generated by CyberSec Extension | Sources: Cloudflare DoH, AbuseIPDB");
        return sb.ToString();
    }

    private string BuildUserSummary(MxLookupResult d)
    {
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"Mail Server Security Review — {_domain}");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"We have reviewed the mail configuration for the domain {_domain}.");
        sb.AppendLine();
        if (d.MxRecords.Count > 0)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"This domain uses {d.MxRecords.Count} mail server(s):");
            foreach (var mx in d.MxRecords)
                sb.AppendLine(CultureInfo.InvariantCulture, $"  - {mx.Value.TrimEnd('.')}");
            sb.AppendLine();
        }
        if (d.SpfIps.Count > 0)
            sb.AppendLine(CultureInfo.InvariantCulture, $"The SPF record authorizes {d.SpfIps.Count} IP address(es) to send email on behalf of this domain.");
        else
            sb.AppendLine("No SPF record was found — anyone could potentially spoof email from this domain.");
        sb.AppendLine();
        var dmarcLine = d.DmarcPolicy switch
        {
            "reject"     => "✅ DMARC policy is set to **reject** — unauthorized emails will be blocked.",
            "quarantine" => "⚠️ DMARC policy is set to **quarantine** — unauthorized emails may go to spam.",
            "none"       => "🔴 DMARC policy is set to **none** (monitor only) — no active protection.",
            _            => "🔴 No DMARC record found — emails from this domain can be spoofed.",
        };
        sb.AppendLine(dmarcLine);
        sb.AppendLine();
        var suspicious = 0;
        foreach (var (_, rep) in d.IpReputations)
            if (rep != null && rep.AbuseConfidenceScore > 25) suspicious++;
        if (d.IpReputations.Count > 0)
        {
            if (suspicious > 0)
                sb.AppendLine(CultureInfo.InvariantCulture, $"⚠️ {suspicious} of the associated IP(s) have been flagged as potentially suspicious.");
            else
                sb.AppendLine(CultureInfo.InvariantCulture, $"✅ All {d.IpReputations.Count} associated IP(s) appear clean.");
            sb.AppendLine();
        }
        sb.AppendLine("If you have questions, please contact the IT Security team.");
        return sb.ToString();
    }
}
