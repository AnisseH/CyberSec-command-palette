using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using CyberSecExt.Models;
using CyberSecExt.Services;

namespace CyberSecExt.Pages;

internal sealed partial class HeaderLookupPage : DynamicListPage
{
    private readonly SettingsManager _settings;
    private readonly HeaderAnalyzerService _analyzer;
    private EmailHeaderResult? _prefetched;
    private string? _analyzedContent;
    private bool _prefetching;
    private int _generation;

    public HeaderLookupPage(SettingsManager settings, HeaderAnalyzerService analyzer)
    {
        _settings = settings;
        _analyzer = analyzer;
        Icon = new IconInfo("");
        Title = "Headers";
        Name = "Email Header Analyzer";
        PlaceholderText = "Copy email headers to clipboard — they are read automatically";
    }

    public override void UpdateSearchText(string oldSearch, string newSearch) { }

    public override IListItem[] GetItems()
    {
        if (!_prefetching)
        {
            var headers = ReadClipboardText();
            var hasHeaders = headers != null && headers.Contains("Received:", StringComparison.OrdinalIgnoreCase);

            // Start a new analysis whenever the clipboard content differs from what we last analyzed
            if (hasHeaders && headers != _analyzedContent)
            {
                _prefetched = null;
                _analyzedContent = headers;
                _prefetching = true;
                var gen = ++_generation;
                _ = PrefetchAsync(gen, headers!);
            }
        }

        if (_prefetching)
            return [new ListItem(new NoOpCommand()) { Title = "Analyzing headers from clipboard…", Subtitle = "Parsing relay chain and checking IP reputation" }];

        if (_prefetched != null)
        {
            var hops     = _prefetched.RelayHops.Count;
            var origin   = _prefetched.OriginIp ?? "unknown";
            var mismatch = _prefetched.HasSenderMismatch ? " · ⚠️ Sender mismatch" : "";
            var subtitle = $"{hops} hop(s) · Origin: {origin}{mismatch}";

            return [
                new ListItem(new HeaderResultPage(_analyzedContent ?? "", _prefetched))
                {
                    Title = "View email header analysis",
                    Subtitle = subtitle,
                    Icon = new IconInfo(""),
                }
            ];
        }

        return [new ListItem(new NoOpCommand())
        {
            Title = "Copy email headers to clipboard, then open this command",
            Subtitle = "Headers are read automatically from clipboard — no need to paste",
        }];
    }

    private async Task PrefetchAsync(int gen, string headers)
    {
        try
        {
            var result = await _analyzer.ParseAsync(headers, _settings.AbuseIpDbKey).ConfigureAwait(false);
            if (_generation != gen) return;
            _prefetched = result;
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

    private static string? ReadClipboardText()
    {
        const uint CF_UNICODETEXT = 13;
        if (!OpenClipboard(IntPtr.Zero)) return null;
        try
        {
            var handle = GetClipboardData(CF_UNICODETEXT);
            if (handle == IntPtr.Zero) return null;
            var ptr = GlobalLock(handle);
            if (ptr == IntPtr.Zero) return null;
            try { return Marshal.PtrToStringUni(ptr); }
            finally { GlobalUnlock(handle); }
        }
        finally
        {
            CloseClipboard();
        }
    }

    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(IntPtr hWndNewOwner);

    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    private static partial IntPtr GetClipboardData(uint uFormat);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr GlobalLock(IntPtr hMem);

    [LibraryImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(IntPtr hMem);
}
