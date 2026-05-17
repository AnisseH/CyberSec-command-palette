using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace CyberSecExt.Models;

internal sealed class RdapResponse
{
    [JsonPropertyName("ldhName")]
    public string LdhName { get; set; } = "";

    [JsonPropertyName("events")]
    public List<RdapEvent> Events { get; set; } = [];

    [JsonPropertyName("entities")]
    public List<RdapEntity> Entities { get; set; } = [];

    [JsonPropertyName("nameservers")]
    public List<RdapNameserver> Nameservers { get; set; } = [];

    [JsonPropertyName("secureDNS")]
    public RdapSecureDns? SecureDns { get; set; }
}

internal sealed class RdapEvent
{
    [JsonPropertyName("eventAction")]
    public string EventAction { get; set; } = "";

    [JsonPropertyName("eventDate")]
    public string EventDate { get; set; } = "";
}

internal sealed class RdapEntity
{
    [JsonPropertyName("roles")]
    public List<string> Roles { get; set; } = [];

    [JsonPropertyName("vcardArray")]
    public List<System.Text.Json.JsonElement> VcardArray { get; set; } = [];

    [JsonPropertyName("publicIds")]
    public List<RdapPublicId> PublicIds { get; set; } = [];
}

internal sealed class RdapPublicId
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "";

    [JsonPropertyName("identifier")]
    public string Identifier { get; set; } = "";
}

internal sealed class RdapNameserver
{
    [JsonPropertyName("ldhName")]
    public string LdhName { get; set; } = "";
}

internal sealed class RdapSecureDns
{
    [JsonPropertyName("delegationSigned")]
    public bool DelegationSigned { get; set; }
}
