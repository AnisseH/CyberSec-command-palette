using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Models;
using CyberSecExt.Services;

namespace CyberSecExt.Pages;

internal sealed partial class IpLookupPage : DynamicListPage
{
    private readonly SettingsManager _settings;
    private readonly AbuseIpDbService _abuseIpDb;
    private string _currentInput = "";
    private AbuseIpDbData? _prefetched;
    private string? _ptrHostname;
    private bool _prefetching;
    private int _generation;

    public IpLookupPage(SettingsManager settings, AbuseIpDbService abuseIpDb)
    {
        _settings = settings;
        _abuseIpDb = abuseIpDb;
        Icon = new IconInfo("");
        Title = "IP";
        Name = "IP Lookup";
        PlaceholderText = "Enter an IP address (e.g. 118.25.6.39)";
    }

    private static string ScoreEmoji(int score) => score switch { <= 25 => "🟢", <= 75 => "🟡", _ => "🔴" };

    public override void UpdateSearchText(string oldSearch, string newSearch)
    {
        var input = newSearch.Trim();
        if (input == _currentInput) return;
        _currentInput = input;
        _prefetched = null;
        _ptrHostname = null;
        _prefetching = false;

        if (!string.IsNullOrWhiteSpace(input) && IPAddress.TryParse(input, out _) && !string.IsNullOrEmpty(_settings.AbuseIpDbKey))
        {
            _prefetching = true;
            var gen = ++_generation;
            _ = PrefetchAsync(gen, input);
        }

        RaiseItemsChanged();
    }

    private async Task PrefetchAsync(int gen, string ip)
    {
        try
        {
            var abuseTask = _abuseIpDb.CheckIpAsync(ip, _settings.AbuseIpDbKey);
            var ptrTask   = ResolvePtrAsync(ip);
            await Task.WhenAll(abuseTask, ptrTask).ConfigureAwait(false);
            if (_generation != gen) return;
            _prefetched   = await abuseTask;
            _ptrHostname  = await ptrTask;
        }
        catch { }
        finally
        {
            if (_generation == gen)
            {
                _prefetching = false;
                RaiseItemsChanged();
            }
        }
    }

    private static async Task<string?> ResolvePtrAsync(string ip)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip).ConfigureAwait(false);
            var hostname = entry.HostName;
            return string.IsNullOrEmpty(hostname) || hostname == ip ? null : hostname;
        }
        catch (SocketException) { return null; }
        catch { return null; }
    }

    public override IListItem[] GetItems()
    {
        if (string.IsNullOrWhiteSpace(_currentInput))
            return [new ListItem(new NoOpCommand()) { Title = "Type an IP address to look up" }];

        if (string.IsNullOrEmpty(_settings.AbuseIpDbKey))
            return [
                new ListItem(new IpResultPage(_currentInput, null, null, missingKey: true))
                {
                    Title = $"Look up {_currentInput}",
                    Subtitle = "⚠️ AbuseIPDB key not configured — open to see details",
                    Icon = new IconInfo(""),
                }
            ];

        if (_prefetching)
            return [new ListItem(new NoOpCommand()) { Title = $"Checking {_currentInput}…", Subtitle = "Fetching reputation from AbuseIPDB" }];

        return [
            new ListItem(new IpResultPage(_currentInput, _prefetched, _ptrHostname, missingKey: false))
            {
                Title = $"Look up {_currentInput}",
                Subtitle = _prefetched == null ? "No data returned" : $"{ScoreEmoji(_prefetched.AbuseConfidenceScore)} {_prefetched.AbuseConfidenceScore}/100 · {_prefetched.CountryName} · {_prefetched.Isp}",
                Icon = new IconInfo(""),
            }
        ];
    }
}
