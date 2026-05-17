using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using CyberSecExt.Models;

namespace CyberSecExt.Services;

internal sealed class HeaderAnalyzerService
{
    private static readonly Regex _ipRegex        = new(@"\[(\d{1,3}(?:\.\d{1,3}){3})\]", RegexOptions.Compiled);
    private static readonly Regex _authProtocol   = new(@"(spf|dkim|dmarc)=(\w+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _fromRegex      = new(@"^From:\s*(.+)$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex _replyToRegex   = new(@"^Reply-To:\s*(.+)$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex _returnPathRegex = new(@"^Return-Path:\s*(.+)$", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);
    private static readonly Regex _receivedRegex  = new(@"^Received:(.+?)(?=^\S|\z)", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex _fromHostRegex  = new(@"from\s+(\S+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _domainRegex    = new(@"@([\w.\-]+)", RegexOptions.Compiled);
    private static readonly Regex _unfoldRegex    = new(@"\n([ \t])", RegexOptions.Compiled);

    private readonly AbuseIpDbService _abuseIpDb;

    public HeaderAnalyzerService(AbuseIpDbService abuseIpDb) => _abuseIpDb = abuseIpDb;

    public async Task<EmailHeaderResult> ParseAsync(string headers, string abuseIpDbKey)
    {
        var result = new EmailHeaderResult();
        try
        {
            // Normalize line endings
            var text = headers.Replace("\r\n", "\n").Replace("\r", "\n");

            // Unfold RFC 2822 header folding (continuation lines start with whitespace)
            text = _unfoldRegex.Replace(text, " ");

            // Parse Received: chain (order in email = newest first, so we reverse for origin-first display)
            var receivedMatches = _receivedRegex.Matches(text);
            var hops = new List<RelayHop>();
            foreach (Match m in receivedMatches)
            {
                var value = m.Groups[1].Value.Trim();
                var ipMatch = _ipRegex.Match(value);
                var ip = ipMatch.Success ? ipMatch.Groups[1].Value : null;
                var fromMatch = _fromHostRegex.Match(value);
                var fromHost = fromMatch.Success ? fromMatch.Groups[1].Value : "";
                var isPrivate = ip != null && IsPrivateIp(ip);
                hops.Add(new RelayHop { Ip = ip, FromHost = fromHost, IsPrivate = isPrivate });
            }
            hops.Reverse(); // oldest hop first = actual path taken
            result.RelayHops = hops;

            // Origin IP = first non-private IP in the chain
            result.OriginIp = hops.FirstOrDefault(h => h.Ip != null && !h.IsPrivate)?.Ip;

            // Parse Authentication-Results
            foreach (Match m in _authProtocol.Matches(text))
                result.AuthResults.Add(new AuthEntry { Protocol = m.Groups[1].Value.ToLowerInvariant(), Result = m.Groups[2].Value.ToLowerInvariant() });

            // Parse envelope headers
            result.From       = _fromRegex.Match(text).Groups[1].Value.Trim();
            result.ReplyTo    = _replyToRegex.Match(text).Groups[1].Value.Trim().NullIfEmpty();
            result.ReturnPath = _returnPathRegex.Match(text).Groups[1].Value.Trim().NullIfEmpty();

            // Sender mismatch: Reply-To or Return-Path domain differs from From domain
            var fromDomain      = ExtractDomain(result.From);
            var replyToDomain   = ExtractDomain(result.ReplyTo);
            var returnPathDomain = ExtractDomain(result.ReturnPath);
            result.HasSenderMismatch =
                (replyToDomain   != null && !string.Equals(replyToDomain,    fromDomain, StringComparison.OrdinalIgnoreCase)) ||
                (returnPathDomain != null && !string.Equals(returnPathDomain, fromDomain, StringComparison.OrdinalIgnoreCase));

            // AbuseIPDB on all unique public IPs
            var publicIps = hops
                .Where(h => h.Ip != null && !h.IsPrivate)
                .Select(h => h.Ip!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (!string.IsNullOrEmpty(abuseIpDbKey) && publicIps.Count > 0)
            {
                var tasks = publicIps.Select(async ip =>
                    (ip, data: await _abuseIpDb.CheckIpAsync(ip, abuseIpDbKey).ConfigureAwait(false)));
                foreach (var (ip, data) in await Task.WhenAll(tasks).ConfigureAwait(false))
                    result.IpReputations[ip] = data;
            }
        }
        catch (Exception ex)
        {
            result.Error = ex.Message;
        }
        return result;
    }

    private static bool IsPrivateIp(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        var b = addr.GetAddressBytes();
        return b[0] == 10 ||
               b[0] == 127 ||
               (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
               (b[0] == 192 && b[1] == 168) ||
               (b[0] == 169 && b[1] == 254);
    }

    private static string? ExtractDomain(string? header)
    {
        if (string.IsNullOrEmpty(header)) return null;
        var m = _domainRegex.Match(header);
        return m.Success ? m.Groups[1].Value.ToLowerInvariant() : null;
    }
}

internal static class StringExtensions
{
    internal static string? NullIfEmpty(this string s) => string.IsNullOrWhiteSpace(s) ? null : s;
}
