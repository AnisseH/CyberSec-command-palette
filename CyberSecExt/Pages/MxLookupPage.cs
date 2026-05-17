using System.Threading.Tasks;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Models;
using CyberSecExt.Services;

namespace CyberSecExt.Pages;

internal sealed partial class MxLookupPage : DynamicListPage
{
    private readonly SettingsManager _settings;
    private readonly MxLookupService _mx;
    private string _currentInput = "";
    private MxLookupResult? _prefetched;
    private bool _prefetching;
    private int _generation;

    public MxLookupPage(SettingsManager settings, MxLookupService mx)
    {
        _settings = settings;
        _mx = mx;
        Icon = new IconInfo("");
        Title = "MX";
        Name = "MX & SPF Lookup";
        PlaceholderText = "Enter a domain name (e.g. gmail.com, 9ahwa.ovh)";
    }

    public override void UpdateSearchText(string oldSearch, string newSearch)
    {
        var input = newSearch.Trim().ToLowerInvariant();
        if (input == _currentInput) return;
        _currentInput = input;
        _prefetched = null;
        _prefetching = false;

        if (IsValidDomain(input))
        {
            _prefetching = true;
            var gen = ++_generation;
            _ = PrefetchAsync(gen, input);
        }

        RaiseItemsChanged();
    }

    private async Task PrefetchAsync(int gen, string domain)
    {
        try
        {
            var data = await _mx.LookupAsync(domain, _settings.AbuseIpDbKey).ConfigureAwait(false);
            if (_generation != gen) return;
            _prefetched = data;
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

    private static bool IsValidDomain(string input) =>
        input.Contains('.') && input.Length >= 4 && !input.StartsWith('.') && !input.EndsWith('.');

    public override IListItem[] GetItems()
    {
        if (string.IsNullOrWhiteSpace(_currentInput))
            return [new ListItem(new NoOpCommand()) { Title = "Type a domain name to look up MX and SPF records" }];

        if (_prefetching)
            return [new ListItem(new NoOpCommand()) { Title = $"Looking up {_currentInput}…", Subtitle = "Fetching MX, SPF, DMARC and IP reputation" }];

        var mx = _prefetched?.MxRecords.Count ?? 0;
        var ips = _prefetched?.IpReputations.Count ?? 0;
        var spfIps = _prefetched?.SpfIps.Count ?? 0;
        var includes = _prefetched?.SpfIncludes.Count ?? 0;
        var spfSummary = includes > 0 ? $"{spfIps} SPF IP(s) via {includes} include(s)" : $"{spfIps} SPF IP(s)";
        var dmarcSummary = _prefetched?.DmarcPolicy switch { "reject" => "🟢 DMARC reject", "quarantine" => "🟡 DMARC quarantine", "none" => "🔴 DMARC none", _ => "🔴 No DMARC" };
        var subtitle = _prefetched == null
            ? "No data yet"
            : $"{mx} MX · {spfSummary} · {dmarcSummary} · {ips} IP(s) checked";

        return [
            new ListItem(new MxResultPage(_currentInput, _prefetched))
            {
                Title = $"Look up {_currentInput}",
                Subtitle = subtitle,
                Icon = new IconInfo(""),
            }
        ];
    }
}
