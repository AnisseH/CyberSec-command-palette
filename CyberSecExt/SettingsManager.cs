using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;

namespace CyberSecExt;

internal sealed class SettingsManager
{
    private readonly Settings _settings;

    public SettingsManager()
    {
        _settings = new Settings();

        _settings.Add(new TextSetting("abuseIpDbKey", "")
        {
            Label = "AbuseIPDB API Key",
            Description = "Get a free key at abuseipdb.com",
        });

    }

    public ICommandSettings Settings => _settings;

    public string AbuseIpDbKey => _settings.GetSetting<string>("abuseIpDbKey") ?? "";
}
