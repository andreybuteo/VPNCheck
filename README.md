# VPN Check

**Is it the VPN, the route, or the service?** VPN Check is a small local tool for Windows, macOS and Linux that checks
which services are reachable through your current VPN (or an explicit proxy), measures the speed of
the route, and explains *why* something does not open: a geo-block by the service, DPI resetting the
TLS handshake, TLS interception, traffic bypassing the VPN, DNS spoofing, rate limits.

One file (`VPNCheck.exe` or `vpncheck`), no installation, no admin or root rights, no cloud, no account. The interface opens in
your browser and talks only to `127.0.0.1`.

[Русская версия](README.ru.md) · Interface languages: English, Русский, Deutsch, 中文, فارسی, العربية

**[Download for Windows](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-windows-amd64.zip)** ·
**[macOS](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-macos.tar.gz)** ·
**[Linux](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-linux-amd64.tar.gz)** ·
[how to start](#download-and-run) · [project page](https://andreybuteo.github.io/VPNCheck/)

![VPN Check](docs/screenshot.png)

## What it does

- **Reachability of reference endpoints**, chosen by kind in "What to check": AI (OpenAI/ChatGPT,
  Anthropic/Claude, Google Gemini, GitHub Copilot, Perplexity, Cursor, xAI Grok), development (GitHub,
  Docker, npm, PyPI, Hugging Face), messengers and social networks (Telegram, Discord, WhatsApp,
  Instagram/Facebook, X, LinkedIn), work (Google, Google Drive, Microsoft, Autodesk Fusion, Notion,
  Figma, Zoom), video and music (YouTube, Spotify, Netflix), "local sites direct" and your own HTTPS
  hosts. A click on a kind selects the whole row. Each probe is one TLS handshake with certificate verification, or one small GET;
  DNS, TCP, proxy, TLS and time to first byte are measured on that same connection.
- **Verdicts with a reason and advice** for every group, for example "the service refuses your exit
  country (`403 unsupported_country`)", "TLS reset after SNI: active blocking", "certificate not
  trusted: TLS interception or a wrong clock".
- **Environment passport** without any network access: running VPN clients, TUN adapters and the
  default route, split tunnelling, local proxies, Windows proxy settings. The recommended route is
  one click away.
- **Two-route diagnosis**: probes a problem group through the selected route *and* the alternative
  one (local proxy of the VPN client vs. the system route), which shows whether applications bypass
  the VPN.
- **Speed test** through the same route: latency, download and upload via Cloudflare's nearest node
  (its city code is shown), or download from Hetzner in Falkenstein or Helsinki as a fixed reference.
  A flying dot draws the speed live; from 100 Mbit/s it warms up, from 200 it trails an orange comet
  with sparks and a glowing plasma cap in front, from 500 it burns gold.
- **Split-routing check** ("Russia / China / Iran direct" groups): compares the address a local
  site sees (Yandex Internetometer, Bilibili, ifconfig.ir) with the exit seen by Cloudflare through
  the same route, and tells whether local sites go direct while everything else goes through the
  VPN: the home flag when they do, a red card with the country they go through when they do not.
  The country comes from the local site's own answer (Yandex names the city, matched to a country by
  a built-in table); no address is sent to any third party. It only observes and never changes routes or VPN
  rules. The group of your own country is selected by default (Windows region, then language).
  China and Iran were not tested from inside those countries; ifconfig.ir is behind Cloudflare, so
  it tests a rule by the .ir domain, not geoip:ir.
- **Exit IP log**: the last 10 checks and speed tests with exit IP, country flag, time and the result
  of that time (reachable / errors and the "… direct" verdict, or download / upload), so different
  exits can be compared at a glance; the same address always has the same colour. A click shows the
  full result of that time, a second click returns to the current one.
- **Old results look old**: a check or a speed test older than 30 minutes is shown faded, with its
  age ("19 hours ago"), so a result from yesterday is not mistaken for a fresh one.
- **History and export**: the last 100 runs, comparison of two runs, JSON/CSV export and a full
  diagnostic JSON report meant for a human or an LLM to read.

## Gentle by design

VPN Check is meant to be pressed by a person now and then, never to load anybody's servers:

- probes: at most 4 at a time and one per host, a pause between runs (60 s by default, adjustable),
  no redirects, no retries, at most 64 KiB read per response; a host that answers 403 or a CAPTCHA
  is not probed again in that run, 429 pauses it according to `Retry-After` (15 min otherwise);
- speed test: only on request, 8 s per phase, 4 connections, about 150 MB down and 50 MB up at most,
  3 minutes between tests and at most 20 a day; 429, 403 or a challenge stops the test at once and
  pauses that server;
- an honest `User-Agent: VPNCheck/<version> (...)`, no browser impersonation.

## Download and run

| System | Download | |
|---|---|---|
| **Windows 10/11** (x64) | [**VPNCheck-windows-amd64.zip**](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-windows-amd64.zip) | unpack, run `VPNCheck.exe` |
| **macOS** (Apple M1–M4 and Intel) | [**VPNCheck-macos.tar.gz**](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-macos.tar.gz) | unpack, run `vpncheck` |
| **Linux** x64 | [**VPNCheck-linux-amd64.tar.gz**](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-linux-amd64.tar.gz) | unpack, run `./vpncheck` |
| **Linux** ARM64 | [VPNCheck-linux-arm64.tar.gz](https://github.com/andreybuteo/VPNCheck/releases/latest/download/VPNCheck-linux-arm64.tar.gz) | unpack, run `./vpncheck` |

The links always lead to the latest version. Checksums: [SHA256SUMS.txt](https://github.com/andreybuteo/VPNCheck/releases/latest/download/SHA256SUMS.txt) ·
all versions: [Releases](https://github.com/andreybuteo/VPNCheck/releases) · project page: [andreybuteo.github.io/VPNCheck](https://andreybuteo.github.io/VPNCheck/).

Connect your VPN, start the program, and the interface opens in your browser. Check the route in the
header (system route / TUN, or the local proxy of your VPN client), press **Start check**, then
**Speed** if you want a speed test. On the first start the program offers to **install itself**: it
copies itself to a permanent folder and creates a "VPN Check" shortcut (Start menu and desktop on
Windows, the applications menu on Linux, `~/Applications` on macOS); no admin rights needed.

### First start: the system warning

The program is free and **not code-signed** (a signature costs money every year), so the system
warns once. Do not switch protection off; compare the checksum if you want to be sure.

**Windows** — "Windows protected your PC": press **More info**, then **Run anyway**.

![What to press in the Windows warning](docs/img/warn-windows-en.svg)

**macOS** — "cannot be opened because it is from an unidentified developer": open **System
Settings → Privacy & Security** and press **Open Anyway** next to the message about `vpncheck`
(or run `xattr -dr com.apple.quarantine vpncheck` in Terminal). Homebrew (below) avoids the prompt.

![What to press in macOS settings](docs/img/warn-macos-en.svg)

**Linux** — no warning:
```sh
tar xzf VPNCheck-linux-amd64.tar.gz && cd VPNCheck-*/
sha256sum -c vpncheck.sha256
./vpncheck
```
Without a desktop (a server over SSH) run `./vpncheck --no-browser --port 18800`, forward the port
(`ssh -L 18800:127.0.0.1:18800 host`) and open the printed link locally.

### Install with one command

Package managers install, add to PATH and update the program for you.

| | |
|---|---|
| **Windows**, [Scoop](https://scoop.sh) | `scoop bucket add vpncheck https://github.com/andreybuteo/VPNCheck`<br>`scoop install vpncheck` |
| **macOS / Linux**, [Homebrew](https://brew.sh) | `brew tap andreybuteo/vpncheck https://github.com/andreybuteo/VPNCheck`<br>`brew install vpncheck` |
| **Windows**, winget | coming soon (`winget install AndreyButeo.VPNCheck`) |

### Good to know

- Closing the browser tab does not stop the program; use the power button in the header. Starting
  it again does not open a second tab: an open tab is brought forward and flashes its title.
- A **new version** is announced by a small "available" label next to the version number. The
  program asks GitHub at most once a day, only after a check you started; it never downloads
  anything by itself. This can be turned off in the settings.
- Data lives in `%LOCALAPPDATA%\VPNCheck` (Windows), `~/Library/Application Support/VPNCheck`
  (macOS) or `~/.local/share/VPNCheck` (Linux): settings, history, limits, log. External IPs and
  proxy addresses are hidden in exports unless you ask for detailed data.
- Command line: `--no-browser`, `--port N`, `--data-dir PATH`, `--version`, `--demo` (fabricated
  results and no network at all, for trying the interface).
- The environment passport works on all three systems without admin rights: on Linux it reads
  `/proc` and `/sys` (tunnels incl. WireGuard/AmneziaWG, the route the kernel really uses with
  policy routing of wg-quick, sing-box or Clash TUN), on macOS it uses `networksetup`, `route`,
  `lsof`, `ps` and `scutil --proxy`; the system proxy is read from Windows, GNOME, KDE or macOS
  settings and `HTTP(S)_PROXY`.

## Languages

All six interface languages are built into the exe. The language follows your browser/Windows and
can be switched in the header. Verdicts, errors and exports are written in the selected language.

Translations live in [`internal/i18n/locales`](internal/i18n/locales) as JSON maps from the Russian
source text to the translation. The source texts are collected by `go run ./tools/i18nkeys` into
`internal/i18n/keys.json`; `go test ./internal/i18n` fails if a language misses a key or changes a
`%s`/`%d` placeholder. Corrections by native speakers are very welcome, especially for Chinese,
Persian and Arabic.

## Build from source

Requires Go 1.27 on Windows (`winget install GoLang.Go`):

```powershell
.\build.ps1
```

The script runs `go vet` and `go test`, builds `dist\VPNCheck.exe` (no CGO, standard library only,
`-trimpath -ldflags "-s -w -H windowsgui"`), prints size and SHA-256 and creates the Windows ZIP; then it builds Linux amd64/arm64 `tar.gz`
archives (`tools/tarball` sets the executable bit), one universal macOS program for Apple Silicon
and Intel (`tools/lipo`), `SHA256SUMS.txt` and the package-manager descriptions (`tools/manifests`:
`bucket/vpncheck.json` for Scoop, `Formula/vpncheck.rb` for Homebrew, `packaging/winget/`). Asset
names carry no version, so `releases/latest/download/<name>` always points to the latest release.
GitHub Actions (`.github/workflows/ci.yml`) runs the tests and a demo start on Windows, Linux and two
Macs (Apple Silicon and Intel); `.github/workflows/pages.yml` publishes the project page from `site/`.

```
cmd/vpncheck/   entry point, Windows resources, browser opener per OS
internal/       probes, address guard, limiter, classification, diagnosis, speed test,
                registry, storage, reports, API, HTTP server, i18n
web/            interface (HTML/CSS/JS), embedded into the exe
tools/          icon generator, translation key extractor, tar.gz packer
docs/           specification, registry of reference endpoints, test report (Russian)
```

## Limitations

- Reference endpoints are checked, not full application scenarios: a reachable YouTube page does
  not prove that video plays, TLS to an API does not prove that a model call succeeds.
- Verdicts are heuristics without packet capture or admin rights; each shows its confidence.
- Speed figures are close to, but not the same as, speedtest.net: the server is different.
- Windows 10/11 x64, macOS (Apple Silicon and Intel) and Linux (amd64, arm64) are supported. macOS
  is tested by the automatic checks on GitHub's Mac machines, not yet by people; reports are welcome.

## For AI assistants

[`llms.txt`](llms.txt) and [`docs/ai-guide.yaml`](docs/ai-guide.yaml) describe the tool in a
machine-readable form: settings, custom endpoints, verdict codes, how to read a report and how to
adapt the tool to a particular user. Give them to an assistant together with a saved JSON report.

## License

[MIT](LICENSE)
