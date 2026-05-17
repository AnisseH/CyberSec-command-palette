using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using CyberSecExt.Models;

namespace CyberSecExt.Services;

internal sealed class MxLookupService
{
    private static readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(12) };
    private readonly AbuseIpDbService _abuseIpDb;
    private readonly Dictionary<string, MxLookupResult> _cache = [];

    private const int SpfMaxDepth  = 10; // RFC 7208 DNS lookup limit
    private const int DnsTypeMx    = 15;

    private static readonly Regex _spfIpRegex      = new(@"ip[46]:([^\s]+)", RegexOptions.Compiled);
    private static readonly Regex _spfIncludeRegex = new(@"include:(\S+)", RegexOptions.Compiled);
    private static readonly Regex _dmarcPolicyRegex    = new(@"(?:^|;)\s*p=(\w+)",  RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _dmarcSubPolicyRegex = new(@"(?:^|;)\s*sp=(\w+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex _dmarcRuaRegex       = new(@"(?:^|;)\s*rua=([^;]+)", RegexOptions.Compiled);

    public MxLookupService(AbuseIpDbService abuseIpDb)
    {
        _abuseIpDb = abuseIpDb;
    }

    public async Task<MxLookupResult> LookupAsync(string domain, string abuseIpDbKey)
    {
        if (_cache.TryGetValue(domain, out var cached))
            return cached;

        var result = new MxLookupResult();

        try
        {
            var mxTask    = FetchMxRecordsAsync(domain);
            var spfTask   = FetchSpfIpsAsync(domain);
            var dmarcTask = FetchDmarcAsync(domain);

            await Task.WhenAll(mxTask, spfTask, dmarcTask).ConfigureAwait(false);

            result.MxRecords = await mxTask;
            (result.SpfIps, result.SpfRaw, result.SpfIncludes) = await spfTask;
            (result.DmarcRaw, result.DmarcPolicy, result.DmarcSubPolicy, result.DmarcRua) = await dmarcTask;

            // Collect all IPs to check: resolved MX hostnames + SPF IPs (resolve all MX hosts in parallel)
            var ipsToCheck = new HashSet<string>(result.SpfIps);

            var resolvedArrays = await Task.WhenAll(
                result.MxRecords.Select(async mx =>
                {
                    try { return await Dns.GetHostAddressesAsync(mx.Value.TrimEnd('.')).ConfigureAwait(false); }
                    catch { return []; }
                })).ConfigureAwait(false);

            foreach (var addrs in resolvedArrays)
                foreach (var addr in addrs)
                    ipsToCheck.Add(addr.ToString());

            if (!string.IsNullOrEmpty(abuseIpDbKey))
            {
                var reputationTasks = ipsToCheck.Select(async ip =>
                    (ip, data: await _abuseIpDb.CheckIpAsync(ip, abuseIpDbKey).ConfigureAwait(false)));

                foreach (var (ip, data) in await Task.WhenAll(reputationTasks).ConfigureAwait(false))
                    result.IpReputations[ip] = data;
            }
        }
        catch (Exception ex)
        {
            result.Error = ex.Message;
        }

        _cache[domain] = result;
        return result;
    }

    private static async Task<(string? raw, string? policy, string? subPolicy, string? rua)> FetchDmarcAsync(string domain)
    {
        var url = $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString("_dmarc." + domain)}&type=TXT";
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-json"));

        try
        {
            using var response = await _http.SendAsync(request).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode) return (null, null, null, null);

            var json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            var doh = JsonSerializer.Deserialize(json, CyberSecJsonContext.Default.DnsOverHttpsResponse);

            foreach (var answer in doh?.Answer ?? [])
            {
                var txt = answer.Data.Trim('"').Replace("\" \"", "");
                if (!txt.StartsWith("v=DMARC1", StringComparison.OrdinalIgnoreCase)) continue;

                var policy    = _dmarcPolicyRegex.Match(txt).Groups[1].Value.ToLowerInvariant();
                var subPolicy = _dmarcSubPolicyRegex.Match(txt).Groups[1].Value.ToLowerInvariant();
                var rua       = _dmarcRuaRegex.Match(txt).Groups[1].Value.Trim();

                return (txt, string.IsNullOrEmpty(policy) ? null : policy,
                             string.IsNullOrEmpty(subPolicy) ? null : subPolicy,
                             string.IsNullOrEmpty(rua) ? null : rua);
            }
        }
        catch { /* ignore */ }

        return (null, null, null, null);
    }

    private static async Task<List<MxRecord>> FetchMxRecordsAsync(string domain)
    {
        var url = $"https://cloudflare-dns.com/dns-query?name={domain}&type=MX";
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-json"));

        using var response = await _http.SendAsync(request).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) return [];

        var json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        var doh = JsonSerializer.Deserialize(json, CyberSecJsonContext.Default.DnsOverHttpsResponse);

        var records = new List<MxRecord>();
        foreach (var answer in doh?.Answer ?? [])
        {
            if (answer.Type != DnsTypeMx) continue;
            var spaceIdx = answer.Data.IndexOf(' ');
            if (spaceIdx < 0) continue;
            if (!int.TryParse(answer.Data[..spaceIdx], out var priority)) continue;
            records.Add(new MxRecord { Priority = priority, Value = answer.Data[(spaceIdx + 1)..] });
        }
        return [.. records.OrderBy(r => r.Priority)];
    }

    private static async Task<(List<string> ips, List<string> raw, List<string> includes)> FetchSpfIpsAsync(string domain)
    {
        var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rawEntries = new List<string>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        await ExpandSpfAsync(domain, ips, rawEntries, visited, depth: 0).ConfigureAwait(false);

        // visited minus the root domain = all expanded include: domains
        visited.Remove(domain);
        return ([.. ips], rawEntries, [.. visited]);
    }

    private static async Task ExpandSpfAsync(
        string domain, HashSet<string> ips, List<string> rawEntries,
        HashSet<string> visited, int depth)
    {
        if (depth > SpfMaxDepth || !visited.Add(domain)) return;

        var url = $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString(domain)}&type=TXT";
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-json"));

        try
        {
            using var response = await _http.SendAsync(request).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode) return;

            var json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            var doh = JsonSerializer.Deserialize(json, CyberSecJsonContext.Default.DnsOverHttpsResponse);

            var includes = new List<string>();

            foreach (var answer in doh?.Answer ?? [])
            {
                var txt = answer.Data.Trim('"').Replace("\" \"", "");
                if (!txt.StartsWith("v=spf1", StringComparison.OrdinalIgnoreCase)) continue;

                if (depth == 0) rawEntries.Add(txt);

                foreach (Match m in _spfIpRegex.Matches(txt))
                {
                    var entry = m.Groups[1].Value;
                    ips.Add(entry.Contains('/') ? entry.Split('/')[0] : entry);
                }

                foreach (Match m in _spfIncludeRegex.Matches(txt))
                    includes.Add(m.Groups[1].Value);
            }

            // Expand each include sequentially — shared mutable state, and depth is shallow
            foreach (var inc in includes)
                await ExpandSpfAsync(inc, ips, rawEntries, visited, depth + 1).ConfigureAwait(false);
        }
        catch { /* DNS lookup failure for this include — skip */ }
    }
}
