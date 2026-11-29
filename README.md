# Proxman

Proxman lets you choose which sites use a free VPN route in Google Chrome.
The dark-mode extension runs on macOS, Linux, and Windows with a local Python
helper. The helper uses the official sing-box core for userspace OpenVPN and WireGuard.

The default route uses RiseupVPN in Montreal and requires no account. VPN Gate
Japan is an optional fallback run by volunteers. You can also import a Proton VPN
Free or other supported WireGuard profile, or set up Tor as a fallback.
Live existing-account setup for Proton Free was verified on macOS. New Proton signup is still under qualification.
Proxman only integrates free routes that can be set up and used without payment
information. Providers can offer optional paid plans. Oracle Cloud Always Free
requires payment verification during signup and is excluded. [Oracle Free Tier FAQ](https://www.oracle.com/cloud/free/faq/)

## Scope in Chrome

Enable routing in the Chrome profile you want Proxman to manage. Regular windows in that profile share its proxy and privacy settings. Other profiles and browsers keep their own settings.

Incognito access is off by default. In `chrome://extensions`, open Proxman’s
**Details** and turn on **Allow in Incognito** to use the same scope, rules, and
account pool in that profile’s Incognito windows. Proxman settings show when
Incognito routing is active. **Enable routing** controls both regular and
authorized Incognito windows. Turn off **Allow in Incognito** to stop routing
Incognito traffic through Proxman and keep routing in regular windows.

The helper runs loopback SOCKS listeners, userspace WireGuard endpoints with `system: false`, and a client-only Tor process when a managed route exists. It does not install a TUN adapter, change OS proxy/DNS/default routes, discover browser installations, edit other browser profiles, or start a desktop VPN app. Installing a core binary for macOS/Linux/Windows adds an executable, not a system VPN configuration.

“All sites in this profile” expands the domain coverage inside the selected profile only. Use a dedicated browser profile if you want Proxman browsing separate from other regular windows. A manually installed/enabled Proxman extension in another profile makes that profile a separate explicit target; the helper does not enroll it automatically.

The settings page and toolbar popup use dark mode by default, including form fields and status messages.

> **Status:** `0.0.1` alpha.

## Setup

Use Google Chrome 120 or later and Python 3.11 or later. Keep the complete Proxman
source or download in one permanent folder. No administrator privileges or Node.js
are needed for normal setup.

1. Open `setup-proxman.cmd` on Windows or `setup-proxman.command` on macOS.
   On Linux, run the executable `setup-proxman.sh` from your download. The
   launcher locates its own files, downloads and verifies the official sing-box
   core if needed, and registers the per-user Chrome helper for this extension.
2. In the regular Chrome profile you want to use, open `chrome://extensions`.
   Turn on **Developer mode**, click **Load unpacked**, and select the
   `extension` folder from the same download. For an existing installation in
   that folder, use its **Reload** button.
3. Open Proxman settings and click **Set up Proxman**. Chrome may ask you to let
   Proxman communicate with its local helper. The button starts the helper,
   pairs it, and adds the free RiseupVPN route. Select **Include VPN Gate
   fallback** before running setup if you want the Japan fallback too.
4. Add your site rules and enable routing when you're ready. Setup leaves
   routing off. To stop the browser-started helper, turn routing off and use
   **Disconnect helper** under **Manual helper connection**, or close Chrome.

Chrome handles the first unpacked load in the profile you choose. The setup
launcher handles the operating-system registration. [Chrome native messaging documentation](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)

For an update in a different folder, turn off Proxman routing and remove the
old extension from the target profile before opening the new setup launcher.
The launcher replaces a recognized Proxman helper registration and preserves
local VPN accounts. On macOS, it also retires the older Proxman LaunchAgent
when it can verify that registration. Chrome assigns the new folder a new
extension ID, so export any site rules you want to bring over before removing
the old copy.
Run setup again if you move the unpacked files.

For advanced setups, `--extension-id ID` uses the ID on the extension card in
`chrome://extensions`. Set `PROXMAN_PYTHON` to the path to a specific Python
interpreter if you maintain more than one installation.
To add free routes from a terminal without starting Chrome, run
`python3 scripts/setup.py --seed` on macOS or Linux, or
`py -3 scripts/setup.py --seed` on Windows, from the Proxman folder. Add
`--with-vpn-gate` to include the optional fallback. Running setup again reuses
existing routes and preserves any disabled route. The launchers can also take
these arguments from another working directory.

### Ask a coding agent to set it up

Copy and paste this instruction into your coding agent:

> Set up Proxman from this folder for my chosen regular Google Chrome profile. Read the README Setup section and open the platform setup launcher to install or update the local helper. If it fails, report the installer error. For the first unpacked load, reload, or Chrome permission prompt, use the supported browser/computer-use integration for this client. If it is missing, install or enable an official integration from the client vendor first, following any human authorization and OS permission prompts. Obtain my authorization before interacting with regular Chrome if I have not given it. Load only the Proxman extension folder in that profile, open its settings, click Set up Proxman, and verify that the local helper is paired and RiseupVPN Montreal is listed. Leave routing off. Keep other browsers, profiles, and OS proxy settings untouched. Keep pairing tokens out of logs and chat.

Use the Chrome UI for the first unpacked load. Existing installs can also reload
through the authenticated Proxman agent bridge with `reload-extension`. See
[agent commands](docs/agent-api.md) for profile selection and confirmation. The
settings page shows the helper port under **Manual helper connection**. Pass that
port to `scripts/proxmanctl.py --port PORT` when the browser started the helper.

### Manual helper connection

Start the helper with the platform's `start-proxman` launcher. Keep the window
open, copy the token, and enter it under **Manual helper connection** in Proxman
settings. The default port is `8765`. If that port is occupied, pass `--port`
to the launcher and enter the same port in settings.

### Run the helper automatically (macOS)

On macOS, use the setup script below to create a LaunchAgent for your user account.

```sh
python3 scripts/install_service.py install     # writes ~/Library/LaunchAgents/com.proxman.helper.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.proxman.helper.plist   # start it now, optional
```

`~/Library/LaunchAgents/com.proxman.helper.plist` starts the helper at login (`RunAtLoad`) and restarts it
only after a crash or non-zero exit (`KeepAlive` → `SuccessfulExit = false`), logging to
`~/Library/Application Support/Proxman/helper.log`. One helper owns port `8765`; a second copy exits
immediately instead of fighting the first, so a supervisor cannot restart-loop it. `install_service.py print`
shows the plist before writing it, and the script refuses to run on Linux or Windows.

```sh
launchctl kickstart -k gui/$(id -u)/com.proxman.helper   # restart on the current code
launchctl bootout    gui/$(id -u)/com.proxman.helper     # stop it
python3 scripts/install_service.py uninstall             # remove the LaunchAgent file
```

macOS only. Linux and Windows have no supervisor installed by this project yet: use `start-proxman.sh`
or `start-proxman.cmd` and keep the window open. A `systemd --user` unit or a Task Scheduler entry
would be the equivalent, and is not shipped.

If your OS requires confirmation before opening a downloaded script, you can use the Python command directly. A changed extension folder requires **Reload** in `chrome://extensions`. Other proxy-controlling extensions must release control first; Tampermonkey can remain installed.

## Add a free route

Open the options page and click **Add free provider route** in the account pool. No signup, no account and no email: the helper fetches RiseupVPN's anonymous certificate, writes a userspace `openvpn-client` configuration and starts the tunnel, and the route joins the pool ahead of Tor. The verified exit is Montreal (CA). Amsterdam is not offered: every reachable Amsterdam gateway exits in France (both geo sources agree), so an NL claim would be a wrong-country route — the helper refuses `--country nl` with that evidence instead of trying. Agents can do the same through the bridge:

```sh
python3 scripts/proxmanctl.py command '{"type":"add-account","account":{"name":"RiseupVPN · Montreal CA","provider":"riseup","country":"ca"}}'
```

If the primary route is unhealthy, the options page also offers **Add VPN Gate fallback**. It is equally free and account-free, but its exits are volunteer hosts that can observe traffic, so it ranks below every operator-controlled provider and only above Tor; the helper fetches a relay profile from VPN Gate's public API and starts the same userspace `openvpn-client` tunnel (Japan, Canada or Romania). CLI equivalent:

```sh
python3 companion/proxman.py add-vpngate --country jp
```

Tor is a last resort, not the recommended route. Open **Last resort: Tor** in the account pool to add it: the helper launches its own Tor process, probes it, and the route joins the pool, always ranked below every other exit. CLI equivalent:

```sh
python3 companion/proxman.py add-tor
# optional: --country nl --name "Tor NL"
```

A managed route needs a `tor` binary. The helper checks `serve --tor PATH`, then `PROXMAN_TOR`, `PATH`, and common install paths, including the macOS Homebrew locations and the Windows Tor Browser bundle. macOS: `brew install tor`. Linux: install your distribution's `tor` package. The helper stops the process it started on shutdown; it does not install Tor or control an existing daemon. A pre-existing standalone daemon is a separate **Existing Tor** import with its loopback SOCKS5 port, commonly `9050`.

Each healthy exit now reports the country it actually leaves from: the probe reads the exit IP, and the
helper resolves that IP to a country from a **consensus** of two independent sources — `ip-api.com` over
cleartext HTTP and `country.is` (MaxMind GeoLite) over HTTPS. If any source names a blocked jurisdiction the
exit is ineligible, even when the others disagree: measured on 2026-11-21, Riseup's Amsterdam gateways answered `NL`
to Cloudflare but `FR` to both registries (and `vpn06-ams` carried no traffic at all), so no Amsterdam route exists; `FR` is blocked here. Those requests carry the exit IP but
necessarily also reveal this machine's own public address to the two services; an answer is cached for ten
minutes before checking again. `PROXMAN_GEO=off` disables the lookups. Proxman requires a verified
exit country before it can route traffic, and the helper reports when the lookups are off.
Narrow the route with `--country nl`, or widen it with `--exclude ''`. Managed routes avoid US exits by default
because the state age-verification laws that motivate this tool are US state law.

A managed route now keeps one circuit for the session (`MaxCircuitDirtiness` and `NewCircuitPeriod` are set to
24 hours) and is **not** rotated automatically when a request fails — an exit that changes mid-session is what makes
a site treat the visit as suspicious. **Next account for this site** in the toolbar requests a fresh circuit on demand.

Tor rotates or rebuilds a circuit when an exit fails, so the exit can change during a session.
Tor exit addresses are public. Sites that block known proxy addresses will challenge Tor exits
regardless of country or stability. For those sites, use a WireGuard profile with a fixed server address.

Tor exits are slow and shared. For video, WireGuard profiles are usually better. Chrome routed through Tor does not gain Tor Browser's fingerprinting or isolation protections.

## Add free accounts

### Proton VPN Free — preferred for an independent account pool

Proton VPN Free requires an account. In Proxman, open **Set up Proton
automatically**, enter a non-Proton recovery email you can access, and click
**Authorize Proton setup**. The local account label is optional. Proxman opens and fills the free signup
form. You submit it in the Proton tab. A generated password is saved locally in
the helper before signup. Complete any CAPTCHA, SMS code, two-factor prompt, or
required terms in Proton. An authorized agent can handle a verification email
link under the [verification limit](docs/agent-api.md). Setup continues
automatically through recognized steps, including WireGuard generation and
local import. Routing keeps your existing setting.

A screen that requires payment information ends the setup attempt. You can
start a fresh attempt on the free path from Proxman settings. Optional paid
plan offers may appear alongside the free form.

For an existing account, choose **Use an existing Proton account**, enter its
email address, and click **Authorize Proton setup**. Complete any required
sign-in step in the Proton tab. If the helper is offline, the form shows a link
to start or reconnect it. A successful setup generates and imports a WireGuard
profile for an eligible free server. Saved generated sign-ins are available in
**Saved Proton sign-ins**. **Resume setup** preserves verification pages.
Authorization lasts one hour and applies to one tab in this regular profile.

Proton documents [free signup](https://protonvpn.com/support/how-to-create-free-vpn-account), [human verification](https://protonvpn.com/support/protonvpn-human-verification), and [WireGuard generation](https://protonvpn.com/support/wireguard-configurations). Manual fallback: download a free-server `.conf` from **Downloads → WireGuard configuration** and use **Import an account manually**. Each imported entry gets a separate loopback userspace tunnel, without an OS VPN app or changes to the system default route.

Agents can use the same setup and routing commands through the authenticated local bridge. If configured, the local Decision Service can help recognize unfamiliar page layouts and answer explicit agent questions. The built-in setup steps work without it. See the [agent CLI and API reference](docs/agent-api.md).

The importer requires one peer, a numeric VPN endpoint, a DNS IP, and full IPv4 `AllowedIPs`. It rejects shell hooks, arbitrary routing overrides, and multi-peer profiles. Use a payment-free route when you supply your own profile or proxy. Proxman cannot determine the plan behind a manually supplied configuration.

### Other WireGuard profiles

**Import an account manually** → **WireGuard profile** accepts a single-peer full-tunnel WireGuard `.conf`: a numeric `Endpoint`, a `DNS` line and IPv4 `0.0.0.0/0` are required, and hostname endpoints or IPv6-only routes are rejected. The importer restrictions above still apply. The provider's own terms, quotas, and exit locations still apply.

### Remote SOCKS5 or HTTP proxy

**Import an account manually** → **Remote SOCKS5 / HTTP proxy** takes a host, port, and scheme. The helper connects through that endpoint and probes it over HTTPS. Proxman does not maintain a public proxy list; use an endpoint you trust and are allowed to use.

### Desktop VPN apps are excluded

Proxman keeps VPN routing in the selected Chrome profile. Windscribe desktop gateways were supported in early builds, but a connected desktop VPN can change routing for other browsers and applications. New imports of that gateway type are rejected. Existing Windscribe entries are retained for reference/removal, migrated to disabled, and cannot be re-enabled. The extension also excludes such entries when paired with an older helper.

If you previously connected a desktop VPN manually, that application's existing network settings are outside Proxman's control. Disconnect it using its own controls if you want its OS-wide tunnel removed. Proxman does not change or reset that external application's settings.

### Tor — optional

Use software from the [Tor Project](https://www.torproject.org/download/). The one-click **Add automatic Tor route** uses a helper-managed process and needs a `tor` binary, as described above. The manual **Existing Tor** import uses a standalone daemon's loopback SOCKS5 listener, commonly `9050`. Leave the OS proxy and other browsers' proxy settings unchanged. Proxman does not install Tor or open/configure Tor Browser. It is optional and often a poor choice for video. Chrome routed through Tor does not gain Tor Browser's fingerprinting protections or account isolation.

## Routing and failover

- **Selected sites:** domain rules include subdomains. The most specific domain rule wins. Unmatched domains connect directly. There are no wildcard or substring matches that could accidentally match `example.com.attacker.test`.
- **Automatic pool:** healthy enabled accounts are tried in priority order. Use the up arrow to change priority. Chrome may temporarily deprioritize proxies after connection failures.
- **Pinned account:** a rule can use one account. If it is unavailable, that rule blocks; it does not silently pick another account.
- **All sites in this profile:** sites without a rule use the automatic pool, including separate video and CDN hosts. Site rules still take priority. Loopback stays direct so the helper remains reachable. Chrome also applies its implicit proxy bypasses.
- **Automatic recovery:** the helper tests verified HTTPS through each gateway approximately once a minute. The extension refreshes once a minute. Unhealthy accounts leave the pool; recovered ones rejoin. Update propagation is not instantaneous.
- **Blocked pages:** main-frame HTTP 451 and selected proxy/connection errors trigger bounded account rotation and reload. HTTP 403 is not automatically retried because it can represent authorization failure. A geographic notice returned with HTTP 200 needs **Next account for this site** in the toolbar.
- **Fallback:** matched PAC routes contain only eligible gateways. With **When no account is available** set to **Block matched sites** (default), an empty pool uses a deliberately unavailable loopback proxy. **Fall back to direct connection** returns `DIRECT` for exhausted matched routes. The PAC is mandatory and independently expires cached health after three minutes. Existing page content or connections are not retroactively erased or moved. When routing is on with no available exit, the options page shows a blocking-state banner with the Tor shortcut.
- **Retry scope:** in regular windows, an account rejected for a site is excluded from that site's automatic pool for ten minutes. Subdomains share their matching rule's retry scope. **Reset retries** clears exclusions. Exhaustion stops reloading. Incognito uses the pool's proxy failover and keeps private hostnames out of Proxman's site retry state. Manage saved rules in the regular profile's settings.

Free services can be congested, capped, or blocked by a destination. The tool cannot guarantee access or read providers' remaining data allowances from a WireGuard file. It detects failed connectivity, not billing quotas. Each setup requires a separate authorization; it does not automate mass account creation or combine quotas. The optional region label is an annotation you enter. Proxman measures the exit country separately.

The starter-domain button is optional and adds a few example domains, including `pornhub.com` and `xhamster.com`. CDN hostnames can change. The all-sites mode for the selected profile is the practical option when a site pulls media from unrelated domains.

## Privacy and local data

Proxman collects no telemetry, analytics, usage reports, or crash reports. It
has no reporting server. Browsing rules, pairing secrets, and imported account
credentials stay in local storage and are used to provide the features you
enable. Main-frame request status is handled locally for retry and failover.

The installer downloads the tunnel engine from GitHub. Your selected VPN providers and proxies
carry traffic you route through them. Health checks query Cloudflare through
the route and use two third-party country lookups. Those lookup services receive
the exit IP and see the caller's public IP. Set `PROXMAN_GEO=off` before
starting the helper to disable country lookups. Optional provider onboarding uses
the provider's own site and API. If you configure a Decision Service, it
receives only the bounded inputs described in the agent API reference.

### Local storage and permissions

The companion binds only to `127.0.0.1`. Its API requires a random bearer token
and rejects web-page origins and unexpected Host headers. WireGuard keys stay
out of API account responses and rule exports. Onboarding content scripts load
only on the documented Proton domains and perform automation only
in an authorized setup tab. Proxman has no cloud sync.

Account keys and the helper token live in `accounts.json` under:

| Platform | Default directory |
|---|---|
| macOS | `~/Library/Application Support/Proxman` |
| Linux | `$XDG_CONFIG_HOME/proxman` or `~/.config/proxman` |
| Windows | `%LOCALAPPDATA%\Proxman` |

On macOS/Linux, account files use mode `0600` and the directory uses `0700`. On Windows, the helper applies and verifies an owner-only ACL for credential files. Keep the state directory in your private user profile. This is local file protection, not encrypted-at-rest vault storage. Protect backups accordingly. Temporary runtime configs also contain keys and are removed on normal shutdown; abrupt termination may leave them in the same private directory.

The browser-started helper uses a connection held by the extension worker. If Chrome restarts and the helper is disconnected, turn routing off, click **Set up Proxman**, and wait for your exits to become available before enabling routing again. Rules and accounts persist locally. Health and retry exclusions are rebuilt after a restart. Manual pairing keeps the token in trusted extension storage. Rule exports omit pairing tokens, private keys, and account metadata. Pinned account IDs refer to the original helper store; moving only a rule export to a different store leaves those pins blocked until you replace them.

While routing is enabled, Proxman controls Chrome's WebRTC non-proxied UDP policy and disables network prediction in the selected profile. Chrome applies these settings to Incognito only when you turn on **Allow in Incognito**. Disabling routing clears Proxman's proxy and privacy settings so Chrome's underlying preferences apply. Website permissions are needed to observe main-frame network failures and HTTP 451 responses in regular windows. The extension does not inspect page bodies.

Each enabled gateway is periodically probed against `https://www.cloudflare.com/cdn-cgi/trace` **through that gateway**, with normal certificate validation. The response supplies the exit IP and country; Cloudflare's `T1` value means a Tor exit, reported without a country. No direct fallback probe is performed. Probe traffic consumes a small amount of any capped allowance. Cloudflare outages or blocks can mark working gateways unavailable; the conservative result is a blocked matched route, or a direct one when fallback is set that way.

## Command-line management

All commands have `--help`. Place `--state-dir PATH` before the command if using a custom private store.

```sh
python3 companion/proxman.py add-tor
python3 companion/proxman.py add-tor --country nl --name "Tor NL"
python3 companion/proxman.py add-wireguard "Proton Free" ./proton-free.conf
python3 companion/proxman.py add-wireguard "Own server" ./self-hosted.conf --provider wireguard
python3 companion/proxman.py add-gateway "Standalone Tor" --provider tor --port 9050
python3 companion/proxman.py add-proxy "Remote SOCKS" proxy.example.net --port 1080 --scheme socks5
python3 companion/proxman.py accounts
python3 companion/proxman.py serve --sing-box ./bin/sing-box
python3 companion/proxman.py remove ACCOUNT_ID
```

Use `py -3` on Windows, and `./bin/sing-box.exe` for the executable. CLI and API edits use an OS file lock and reload-before-mutation so they cannot overwrite each other's changes. A running helper notices CLI account changes on its next check. Only run one helper per account store.

## Development and GitHub checks

From the public source tree, install Python development dependencies from
`requirements-dev.txt` and Node dependencies with `npm ci`. The GitHub
workflow checks Linux x64, Windows x64, and Apple Silicon macOS. It verifies the
runner architecture, installs the official core, and runs the Node tests,
Python tests with local WireGuard, and isolated Chromium tests. The tests create
their own loopback certificates and use synthetic account data. A native
messaging smoke test runs the platform setup launcher from outside its folder,
upgrades an existing installation, and starts and stops the native helper in
a disposable profile. The Windows smoke requires a GitHub-hosted runner to
isolate its native host registration.

The browser job exercises every control it finds on the extension pages it tests.
That includes each choice in a menu and both states of a checkbox. The tests also
check what each action does, such as saving a setting, getting a helper response,
or opening a page. Tests use fixtures for provider pages and Chrome permission responses. Run
`npm run test:browser` to see the control report in `output/playwright/ui-controls.json`.
GitHub Actions keeps this inventory and the scenario results for each lane.

To prepare a public source tree from a development checkout, run
`python3 scripts/package.py --check`, then
`python3 scripts/package.py --stage-public NEW_DIRECTORY`. Review the staged
tree before publishing it from a fresh repository. The source stage includes
the CI files and public fixtures. In that repository, run
`python3 scripts/package.py --check-public` to verify the staged files and
launcher permissions against the public allowlist. The runtime ZIPs are
configured separately.
