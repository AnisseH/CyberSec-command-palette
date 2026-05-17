using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace CyberSecExt.Models;

[JsonSerializable(typeof(AbuseIpDbCheckResponse))]
[JsonSerializable(typeof(RdapResponse))]
[JsonSerializable(typeof(DnsOverHttpsResponse))]
[JsonSourceGenerationOptions(
    PropertyNameCaseInsensitive = false,
    NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.AllowReadingFromString)]
internal sealed partial class CyberSecJsonContext : JsonSerializerContext
{
}
