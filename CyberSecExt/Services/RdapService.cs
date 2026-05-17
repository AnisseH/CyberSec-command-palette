using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using CyberSecExt.Models;

namespace CyberSecExt.Services;

internal sealed class RdapService
{
    private static readonly HttpClient _http;
    private readonly Dictionary<string, RdapResult> _cache = [];

    static RdapService()
    {
        _http = new HttpClient() { Timeout = TimeSpan.FromSeconds(12) };
        // DefaultRequestHeaders persists across the HTTP redirect rdap.org issues to the real RDAP server.
        // User-Agent is required — rdap.org returns 403 to headless clients without one.
        _http.DefaultRequestHeaders.Add("Accept", "application/rdap+json");
        _http.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0");
    }

    public async Task<RdapResult> LookupAsync(string domain)
    {
        if (_cache.TryGetValue(domain, out var cached))
            return cached;

        string? json = null;
        try
        {
            using var response = await _http.GetAsync(
                $"https://rdap.org/domain/{Uri.EscapeDataString(domain)}").ConfigureAwait(false);

            json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                var snippet = json.Length > 300 ? json[..300] + "…" : json;
                var err = new RdapResult
                {
                    Error = $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}",
                    DebugInfo = $"URL: https://rdap.org/domain/{domain}\nStatus: {(int)response.StatusCode} {response.ReasonPhrase}\nBody: {snippet}",
                };
                _cache[domain] = err;
                return err;
            }

            var rdap = JsonSerializer.Deserialize(json, CyberSecJsonContext.Default.RdapResponse);
            if (rdap == null)
            {
                var err = new RdapResult
                {
                    Error = "Deserialised null — empty or non-JSON response",
                    DebugInfo = $"Body (first 500): {(json.Length > 500 ? json[..500] : json)}",
                };
                _cache[domain] = err;
                return err;
            }

            var result = Parse(rdap, domain);
            _cache[domain] = result;
            return result;
        }
        catch (TaskCanceledException)
        {
            // Don't cache timeout — allow the user to retry
            return new RdapResult { Error = "Request timed out (12 s)" };
        }
        catch (Exception ex)
        {
            var debug = json == null
                ? $"Exception before reading body: {ex.GetType().Name}: {ex.Message}"
                : $"Exception during parse: {ex.GetType().Name}: {ex.Message}\nBody (first 500): {(json.Length > 500 ? json[..500] : json)}";

            var err = new RdapResult { Error = $"{ex.GetType().Name}: {ex.Message}", DebugInfo = debug };
            _cache[domain] = err;
            return err;
        }
    }

    private static RdapResult Parse(RdapResponse rdap, string inputDomain)
    {
        var result = new RdapResult
        {
            DomainName = (rdap.LdhName ?? inputDomain).ToLowerInvariant(),
            DnsSec = rdap.SecureDns?.DelegationSigned == true ? "Signed" : "Unsigned",
        };

        foreach (var ns in rdap.Nameservers)
            if (!string.IsNullOrEmpty(ns.LdhName))
                result.NameServers.Add(ns.LdhName.ToLowerInvariant());

        foreach (var ev in rdap.Events)
        {
            if (DateTime.TryParse(ev.EventDate, out var dt))
            {
                switch (ev.EventAction.ToLowerInvariant())
                {
                    case "registration": result.CreatedDate = dt; break;
                    case "expiration":   result.ExpiryDate  = dt; break;
                    case "last changed": result.UpdatedDate = dt; break;
                }
            }
        }

        var registrarEntity = rdap.Entities.FirstOrDefault(e => e.Roles.Contains("registrar"));
        if (registrarEntity != null)
        {
            result.Registrar = ExtractFn(registrarEntity.VcardArray);
            var ianaId = registrarEntity.PublicIds.FirstOrDefault(p => p.Type == "IANA Registrar ID");
            if (ianaId != null)
                result.RegistrarIanaId = ianaId.Identifier;
        }

        return result;
    }

    private static string ExtractFn(List<System.Text.Json.JsonElement> vcardArray)
    {
        // vcardArray = ["vcard", [ ["version",...], ["fn",{},"text","Name"], ... ]]
        if (vcardArray.Count < 2) return "";
        try
        {
            var fields = vcardArray[1];
            foreach (var field in fields.EnumerateArray())
            {
                var arr = field.EnumerateArray().ToList();
                if (arr.Count >= 4 && arr[0].GetString() == "fn")
                    return arr[3].GetString() ?? "";
            }
        }
        catch { /* malformed vcard */ }
        return "";
    }
}

internal sealed class RdapResult
{
    public string DomainName { get; set; } = "";
    public string Registrar { get; set; } = "";
    public string RegistrarIanaId { get; set; } = "";
    public DateTime? CreatedDate { get; set; }
    public DateTime? UpdatedDate { get; set; }
    public DateTime? ExpiryDate { get; set; }
    public List<string> NameServers { get; set; } = [];
    public string DnsSec { get; set; } = "";
    public string? Error { get; set; }
    public string? DebugInfo { get; set; }
}
