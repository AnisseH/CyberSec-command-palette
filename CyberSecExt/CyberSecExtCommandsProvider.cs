using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Pages;
using CyberSecExt.Services;

namespace CyberSecExt;

public partial class CyberSecExtCommandsProvider : CommandProvider
{
    private readonly SettingsManager _settingsManager = new();
    private readonly AbuseIpDbService _abuseIpDb = new();
    private readonly RdapService _rdap = new();
    private readonly ICommandItem[] _commands;

    public CyberSecExtCommandsProvider()
    {
        DisplayName = "CyberSec";
        Icon = IconHelpers.FromRelativePath("Assets\\StoreLogo.png");
        Settings = _settingsManager.Settings;

        var mxService     = new MxLookupService(_abuseIpDb);
        var headerService = new HeaderAnalyzerService(_abuseIpDb);

        _commands = [
            new CommandItem(new IpLookupPage(_settingsManager, _abuseIpDb))         { Title = "IP" },
            new CommandItem(new DomainLookupPage(_rdap))                             { Title = "Domain" },
            new CommandItem(new MxLookupPage(_settingsManager, mxService))           { Title = "MX" },
            new CommandItem(new HeaderLookupPage(_settingsManager, headerService))   { Title = "Headers" },
        ];
    }

    public override ICommandItem[] TopLevelCommands() => _commands;
}
