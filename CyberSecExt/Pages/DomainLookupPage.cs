using System.Globalization;
using System.Threading.Tasks;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Services;

namespace CyberSecExt.Pages;

internal sealed partial class DomainLookupPage : DynamicListPage
{
    private readonly RdapService _rdap;
    private string _currentInput = "";
    private RdapResult? _prefetched;
    private bool _prefetching;
    private int _generation;

    public DomainLookupPage(RdapService rdap)
    {
        _rdap = rdap;
        Icon = new IconInfo("");
        Title = "Domain";
        Name = "Domain WHOIS";
        PlaceholderText = "Enter a domain name (e.g. example.com, google.fr, argos.fund)";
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
            var data = await _rdap.LookupAsync(domain).ConfigureAwait(false);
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
            return [new ListItem(new NoOpCommand()) { Title = "Type a domain name to look up" }];

        if (_prefetching)
            return [new ListItem(new NoOpCommand()) { Title = $"Looking up {_currentInput}…", Subtitle = "Fetching WHOIS via RDAP" }];

        return [
            new ListItem(new DomainResultPage(_currentInput, _prefetched))
            {
                Title = $"Look up {_currentInput}",
                Subtitle = _prefetched == null
                    ? "No data yet"
                    : _prefetched.Error != null
                        ? $"⚠️ {_prefetched.Error}"
                        : $"Registered: {_prefetched.CreatedDate?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "N/A"} · {_prefetched.Registrar}",
                Icon = new IconInfo(""),
            }
        ];
    }
}
