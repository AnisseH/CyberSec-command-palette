using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace CyberSecExt.Models;

internal sealed class AbuseIpDbCheckResponse
{
    [JsonPropertyName("data")]
    public AbuseIpDbData? Data { get; set; }
}

internal sealed class AbuseIpDbData
{
    [JsonPropertyName("ipAddress")]
    public string IpAddress { get; set; } = "";

    [JsonPropertyName("isPublic")]
    public bool IsPublic { get; set; }

    [JsonPropertyName("ipVersion")]
    public int IpVersion { get; set; }

    [JsonPropertyName("isWhitelisted")]
    public bool? IsWhitelisted { get; set; }

    [JsonPropertyName("abuseConfidenceScore")]
    public int AbuseConfidenceScore { get; set; }

    [JsonPropertyName("countryCode")]
    public string CountryCode { get; set; } = "";

    [JsonPropertyName("countryName")]
    public string CountryName { get; set; } = "";

    [JsonPropertyName("usageType")]
    public string UsageType { get; set; } = "";

    [JsonPropertyName("isp")]
    public string Isp { get; set; } = "";

    [JsonPropertyName("domain")]
    public string Domain { get; set; } = "";

    [JsonPropertyName("hostnames")]
    public List<string> Hostnames { get; set; } = [];

    [JsonPropertyName("isTor")]
    public bool IsTor { get; set; }

    [JsonPropertyName("totalReports")]
    public int TotalReports { get; set; }

    [JsonPropertyName("numDistinctUsers")]
    public int NumDistinctUsers { get; set; }

    [JsonPropertyName("lastReportedAt")]
    public string? LastReportedAt { get; set; }

    [JsonPropertyName("reports")]
    public List<AbuseIpDbReport> Reports { get; set; } = [];
}

internal sealed class AbuseIpDbReport
{
    [JsonPropertyName("reportedAt")]
    public string ReportedAt { get; set; } = "";

    [JsonPropertyName("comment")]
    public string Comment { get; set; } = "";

    [JsonPropertyName("categories")]
    public List<int> Categories { get; set; } = [];

    [JsonPropertyName("reporterCountryCode")]
    public string ReporterCountryCode { get; set; } = "";

    [JsonPropertyName("reporterCountryName")]
    public string ReporterCountryName { get; set; } = "";
}
