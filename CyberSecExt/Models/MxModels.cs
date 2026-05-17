using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace CyberSecExt.Models;

internal sealed class MxRecord
{
    public int Priority { get; set; }
    public string Value { get; set; } = "";
}

internal sealed class DnsOverHttpsResponse
{
    [JsonPropertyName("Answer")]
    public List<DnsAnswer> Answer { get; set; } = [];
}

internal sealed class DnsAnswer
{
    [JsonPropertyName("type")]
    public int Type { get; set; }

    [JsonPropertyName("data")]
    public string Data { get; set; } = "";
}

internal sealed class MxLookupResult
{
    public List<MxRecord> MxRecords { get; set; } = [];
    public List<string> SpfIps { get; set; } = [];
    public List<string> SpfRaw { get; set; } = [];
    public List<string> SpfIncludes { get; set; } = [];
    public string? DmarcRaw { get; set; }
    public string? DmarcPolicy { get; set; }    // "reject" | "quarantine" | "none" | null = not found
    public string? DmarcSubPolicy { get; set; } // sp= subdomain policy
    public string? DmarcRua { get; set; }        // aggregate report address
    public Dictionary<string, AbuseIpDbData?> IpReputations { get; set; } = [];
    public string? Error { get; set; }
}
