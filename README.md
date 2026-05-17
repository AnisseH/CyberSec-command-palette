# CyberSec Extension

A security-focused extension for [Windows Command Palette](https://learn.microsoft.com/en-us/windows/powertoys/command-palette/overview) (PowerToys). Provides quick access to IP reputation, domain WHOIS, mail server analysis, and email header forensics — all without leaving your keyboard.

![Version](https://img.shields.io/badge/version-0.4.2-blue) ![Platform](https://img.shields.io/badge/platform-Windows%2011-blue) ![License](https://img.shields.io/badge/license-MIT-green)

---

## Features

### IP Lookup
Look up any IP address and get:
- **AbuseIPDB reputation score** (0–100, color-coded 🟢🟡🔴)
- **PTR / Reverse DNS** hostname
- Geolocation, ISP, usage type, TOR exit node flag
- Recent abuse reports with reporter country and comments
- Copy as technical report or plain-language user summary

### Domain WHOIS
Full WHOIS data for any domain via [RDAP](https://rdap.org) — works for all TLDs:
- Registrar name and IANA ID
- Registration, last-updated, and expiry dates
- Name servers
- DNSSEC status

### MX / SPF / DMARC
Analyse a domain's email infrastructure:
- MX records (priority-ordered)
- SPF record with full `include:` chain expansion (recursive, up to RFC 7208 limit of 10 lookups)
- DMARC policy (`reject` 🟢 / `quarantine` 🟡 / `none` / missing 🔴)
- AbuseIPDB reputation check on every resolved mail server IP
- Copy as technical report or plain-language user summary

### Email Header Analyzer
Forensic analysis of raw email headers to detect phishing:
- Relay chain extracted from all `Received:` headers (origin IP first)
- First non-private IP identified as the real sender origin
- `Authentication-Results` parsed (SPF / DKIM / DMARC pass/fail)
- Sender mismatch detection: flags when `Reply-To` or `Return-Path` domain differs from `From`
- AbuseIPDB reputation on every public relay IP
- **Clipboard-based input** — copy headers in your email client, open the command, analysis starts automatically

---

## Requirements

- Windows 11
- [PowerToys](https://github.com/microsoft/PowerToys) with Command Palette enabled (PowerToys ≥ 0.90)
- [AbuseIPDB](https://www.abuseipdb.com) free API key (1 000 checks/day) — optional, enables IP reputation

---

## Building

### Prerequisites
- Visual Studio 2022 (with **Desktop development with C++** and **Universal Windows Platform** workloads)
- .NET 9 SDK
- Windows 11 SDK 10.0.26100

### Steps

```
git clone https://github.com/anissehamine/CyberSecExt.git
cd CyberSecExt
```

Open `CyberSecExt.sln` in Visual Studio, set the platform to **x64**, then **Build → Deploy**.

Or from the command line:

```
dotnet build CyberSecExt/CyberSecExt.csproj -c Debug -r win-x64
Add-AppxPackage -Register "CyberSecExt\bin\x64\Debug\net9.0-windows10.0.26100.0\win-x64\AppxManifest.xml" -ForceApplicationShutdown
```

> **Note:** Before building you must kill any running `CyberSecExt.exe` process — the COM server holds the executable locked.  
> `taskkill /IM CyberSecExt.exe /F`

### Package identity

The `Package.appxmanifest` publisher is set to the Visual Studio template placeholder (`CN=Microsoft Corporation…`). For development this works with the developer self-signed certificate. If you want to sign for store submission, update the `Publisher` attribute to match your own certificate.

---

## Configuration

After deploying, open Command Palette and search for **CyberSec**. Click the gear icon to open Settings and enter your **AbuseIPDB API key**.

Without the key, IP reputation checks are skipped; everything else (Domain WHOIS, MX/SPF/DMARC, header relay chain) works without any API key.

---

## Architecture

```
CyberSecExt/
├── CyberSecExtCommandsProvider.cs   Entry point — registers 4 commands
├── SettingsManager.cs               AbuseIPDB key setting
├── Commands/
│   └── NamedCopyCommand.cs          Clipboard copy with custom label
├── Models/
│   ├── AbuseIpDbModels.cs           AbuseIPDB API response types
│   ├── RdapModels.cs                RDAP response types
│   ├── MxModels.cs                  MX / SPF / DMARC result types
│   ├── HeaderModels.cs              Email header analysis result types
│   └── JsonContext.cs               AOT-compatible JSON source-gen context
├── Services/
│   ├── AbuseIpDbService.cs          AbuseIPDB v2 API client (cached)
│   ├── RdapService.cs               RDAP domain lookup via rdap.org (cached)
│   ├── MxLookupService.cs           MX + SPF + DMARC via Cloudflare DoH (cached)
│   └── HeaderAnalyzerService.cs     Raw email header parser + AbuseIPDB
└── Pages/
    ├── IpLookupPage.cs              DynamicListPage — pre-fetches on input
    ├── IpResultPage.cs              ContentPage — renders IP result
    ├── DomainLookupPage.cs          DynamicListPage — pre-fetches on input
    ├── DomainResultPage.cs          ContentPage — renders WHOIS result
    ├── MxLookupPage.cs              DynamicListPage — pre-fetches on input
    ├── MxResultPage.cs              ContentPage — renders MX/SPF/DMARC result
    ├── HeaderLookupPage.cs          DynamicListPage — reads clipboard automatically
    └── HeaderResultPage.cs          ContentPage — renders header analysis
```

**Patterns used:**
- Every lookup page pre-fetches data while the user types using a generation counter for cancellation.
- Result pages receive already-loaded data and render synchronously (`RaiseItemsChanged` does not re-trigger `ContentPage.GetContent`).
- All services maintain an in-memory session cache to avoid duplicate requests.
- JSON deserialization uses AOT source-generated contexts (`CyberSecJsonContext`) for trim-safe publishing.

---

## Data Sources

| Data | Source | API Key |
|---|---|---|
| IP reputation | [AbuseIPDB](https://www.abuseipdb.com) | Required (free) |
| Domain WHOIS | [rdap.org](https://rdap.org) | None |
| MX / SPF / DMARC | [Cloudflare DNS-over-HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) | None |
| PTR (reverse DNS) | System DNS (`System.Net.Dns`) | None |
| Email header parsing | Local (RFC 2822) | None |

---

## Author

**Anisse Hamine**

---

## License

MIT — see [LICENSE](LICENSE).
