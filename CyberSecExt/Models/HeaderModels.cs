using System.Collections.Generic;

namespace CyberSecExt.Models;

internal sealed class RelayHop
{
    public string? Ip { get; set; }
    public string FromHost { get; set; } = "";
    public bool IsPrivate { get; set; }
}

internal sealed class AuthEntry
{
    public string Protocol { get; set; } = "";
    public string Result { get; set; } = "";
}

internal sealed class EmailHeaderResult
{
    public List<RelayHop> RelayHops { get; set; } = [];
    public List<AuthEntry> AuthResults { get; set; } = [];
    public string? From { get; set; }
    public string? ReplyTo { get; set; }
    public string? ReturnPath { get; set; }
    public bool HasSenderMismatch { get; set; }
    public string? OriginIp { get; set; }
    public Dictionary<string, AbuseIpDbData?> IpReputations { get; set; } = [];
    public string? Error { get; set; }
}
