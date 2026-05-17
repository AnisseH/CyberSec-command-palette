using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;
using CyberSecExt.Models;

namespace CyberSecExt.Services;

internal sealed class AbuseIpDbService
{
    private static readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(12) };
    private readonly Dictionary<string, AbuseIpDbData?> _cache = [];

    public async Task<AbuseIpDbData?> CheckIpAsync(string ip, string apiKey)
    {
        if (_cache.TryGetValue(ip, out var cached))
            return cached;

        var url = $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90&verbose";
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add("Key", apiKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await _http.SendAsync(request).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            _cache[ip] = null;
            return null;
        }

        var json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        var result = JsonSerializer.Deserialize(json, CyberSecJsonContext.Default.AbuseIpDbCheckResponse);
        _cache[ip] = result?.Data;
        return result?.Data;
    }
}
