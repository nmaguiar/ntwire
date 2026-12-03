# ntwire-gui

`ntwire-gui` is a tray/menu-bar client: the same functionality as `ntwire
connect`, for one or more server profiles held and connected
simultaneously, run from a system tray icon instead of a terminal. It
embeds `pkg/client` directly rather than shelling out to `ntwire`, and
shares its command-line option definitions with `cmd/ntwire` via
`pkg/clientopts`, so the two can't drift apart.

## Two processes, one binary

`ntwire-gui` re-executes itself with a hidden `--window` flag to host its
settings UI, rather than doing everything in one process:

```
core process                         settings-window process
  main thread: tray event loop         main thread: window (native or browser)
  connection manager, N profiles  <->  HTTP client of the core's API
  loopback HTTP+SSE settings API
```

This exists because the tray library's platform backends and a native
window's event loop can't safely share one thread's run loop (see
`internal/gui/tray`'s package doc for the empirical reason this was
settled, not assumed). It also means:

- The tray keeps running, and keeps every tunnel up, independent of
  whatever the settings window is doing -- closing it, crashing it, or
  never opening it at all.
- The settings window is just an HTTP+SSE client of a token-authenticated
  loopback API (`internal/gui/api`), the same pattern `pkg/client`'s own
  local status dashboard already uses. A browser pointed at that API's URL
  works identically to the bundled window.
- A connected profile's **Open dashboard** action opens the local dashboard
  at its **Portal** view. The dashboard's **Settings** view embeds this same
  token-authenticated settings page when the running connection provides it.

## Two build modes

| | Tray | Settings window |
| --- | --- | --- |
| `go build ./cmd/ntwire-gui` (default) | Native (`NSStatusItem` / DBus `StatusNotifierItem` / `Shell_NotifyIcon`) | Opens in the default browser |
| `go build -tags gui ./cmd/ntwire-gui` | Native, same as above | Native webview (`WKWebView` / WebView2 / WebKitGTK) |

When building the Windows GUI binary yourself, use the Windows GUI linker
subsystem so launching it from Explorer or at login does not create a command
prompt:

```powershell
go build -ldflags "-H=windowsgui" -o ntwire-gui.exe ./cmd/ntwire-gui
```

Published Windows `ntwire-gui` releases already use this setting. The command
line tools (`ntwire`, `ntwire-server`, and `ntwire-relay`) intentionally remain
console applications.

The default build needs no C toolchain on Linux or Windows at all;
`internal/gui/tray`'s Linux backend is pure Go over D-Bus, verified by a
`CGO_ENABLED=0` cross-build in CI. It **does** need cgo on macOS regardless
of the `gui` tag -- the tray itself is Cocoa there. `-tags gui` additionally
needs `github.com/webview/webview_go`'s toolchain: a C++ compiler
everywhere, plus `webkit2gtk-4.0`'s dev package on Linux (unverified
against current distro package names; if that `.pc` file isn't installed,
build without `-tags gui` and rely on the browser fallback). `ojob
tasks.yaml op=gui` builds the default (untagged) mode for the host
platform.

The repository release gate builds every command and CI also performs a
native macOS GUI build/test check. Run `ojob tasks.yaml op=release` before a
release; record any missing desktop toolchain as environment-blocked rather
than treating it as a passing GUI validation ([RELEASE.md](RELEASE.md)).

In **Settings**, expand **Smart Proxy** below **Profiles**. Configure and activate individual groups, then turn on **Enable Smart Proxy** to run them and show the tray menu. From the tray you can switch groups, activate them, and open their dashboard or isolated browser. Settings can also export and import group configurations. See the [proxy configuration guide](SMART-EGRESS-PROXY.md).

Choose **Adaptive** under **Routing strategy** to use measured setup time, transfer rates and tunnel load when selecting new connections. In **Failover and health**, you can keep an authorized service connection ready for subsequent requests. Use **Sticky fastest** for whole-group tunnel preference.

**Open isolated browser** prefers SOCKS5 for a group with only direct and deny routes, or when every non-excluded member advertises support for Chromium's numeric IPv4 and IPv6 requests. With both protocols enabled, mixed or disconnected groups use HTTP for new launches. SOCKS5-only groups can open the browser and show a compatibility note when some members lack support. Fully close and reopen the isolated browser to apply a different protocol or local DNS setting. The profile, custom executable and additional Chromium arguments are still taken from your browser settings.

## Profiles and storage

`ntwire-gui` owns its own store, `~/.ntwire/gui.yaml`, holding N server
profiles (a superset of the CLI's single-server `client.Settings`). On
first run, if a CLI `~/.ntwire/config.yaml` exists, it seeds one imported
profile from it -- and after that, never writes `config.yaml` again;
`ntwire connect` remains its only writer. Each profile gets its own status
file under `~/.ntwire/gui/`, so a GUI-managed connection can never delete
or overwrite a CLI session's status file. Deleting a profile removes its
configuration and cleans associated browser profiles that are closed, including
registered profiles in custom locations.

Under **Browser settings**, set an optional default folder for SOCKS browser
profiles. Open **Browser profile settings** on a connected SOCKS tunnel to set
its name, override the folder, or copy the resolved path. See the
[one-time browser profile copy guide](CONFIGURATION.md#socks-browser-profiles).

For an OIDC provider that requires a client secret, open a profile's **SSO
(advanced)** section and enter it as **OIDC client secret**. The secret is
stored only in that profile's `gui.yaml` (which ntwire-gui writes with mode
`0600`) and is sent only to the OIDC token endpoint. It is write-only in the
settings UI and API: after saving, it is never returned or displayed again;
leave the field blank while editing a profile to retain the saved value. A
profile secret takes precedence over `NTWIRE_OIDC_CLIENT_SECRET`; the
environment variable remains the CLI-compatible fallback when no GUI secret
is saved.

### Simple connection setup

When no profiles are configured, ntwire-gui automatically opens its simple
setup page. The user only pastes the `https://` server or relay URL supplied
by their administrator. ntwire-gui then connects immediately: it starts OIDC
sign-in when the server advertises it and otherwise asks the user to choose an
authorized SSH private key. **Add connection…** in the tray opens the same
page at any time. A successful connection opens the local dashboard at Portal;
the dashboard automatically shows its target list if Portal is unavailable.
On a connection that negotiated the multi-lane pilot, expand **WireGuard
lanes** on the **Tunnels** tab to see each lane's carrier, state, active
flows and the latest scaling decision.

The standard browser file chooser does not disclose a selected file's source
pathname to JavaScript. SSH keys selected in the setup or advanced editor are
therefore copied, mode `0600`, under `~/.ntwire/identities/` next to the GUI
configuration. This avoids asking non-technical users to type a filesystem
path while keeping the selected key private to their account.

### Opt-in transport settings

A profile's **🛠️ Advanced** section includes the transport controls in
[CLIENT.md](CLIENT.md#opt-in-transport-settings). **Adaptive WireGuard
carriers** defaults to on for new profiles and existing profiles with no
saved value. Turn it off for a profile to keep legacy negotiation.
Existing controls such as **Try alternate UDP port** remain opt-in.

## Autostart and single instance

Toggling "Start at login" in the tray registers a per-OS login item via
`internal/gui/autostart`: a
`LaunchAgent` plist on macOS, a `.desktop` entry under
`~/.config/autostart` on Linux, or a `HKCU\...\Run` value on Windows. None
of these take effect until the next login -- there is no attempt to
register with the running session manager immediately.

A login-triggered launch passes `--autostart`, which is what makes a
profile with `connect_on_start: true` actually connect; an interactive
launch does not auto-connect anything by itself. Launching a second
instance against the same `gui.yaml` detects the first one (via a lock
file holding its loopback URL, verified live with an authenticated probe,
not just trusted on sight) and raises its settings window instead of
starting a second connection manager.

## Current limitations

- **Unsigned and unnotarized.** macOS users hit Gatekeeper's "unidentified
  developer" warning (right-click -> Open works around it); Windows users
  hit SmartScreen. Both need a paid developer account this project doesn't
  have yet, and are tracked as follow-up work, not planned here.
- **Changing a running tunnel's port** is a settings-window action only
  (`PUT /api/profiles/{id}/tunnels/{name}`, matching `ntwire port`) --
  there is no in-tray text input to collect a new port number.
- **Linux tray visibility** depends on the desktop environment hosting a
  `StatusNotifierItem` tray at all; GNOME needs an extension for this
  (a `fyne.io/systray` constraint, not one this project can work around).
- **Notifications** are not implemented; the tray icon's aggregate state
  (all/some/none connected, or needs attention) is the only ambient signal
  today.

## CLI parity

| `ntwire` | `ntwire-gui` |
| --- | --- |
| `connect` | A profile's Connect action; every flag `pkg/clientopts` exposes as non-hidden appears in the settings form |
| `list` | "Preview tunnels" (`POST /api/profiles/{id}/probe`) |
| `disconnect` | A profile's Disconnect action |
| `port` | Settings window's live per-tunnel port change |
| `logout` | "Clear SSO tokens" |
| `keygen` | Settings window's "Generate new identity…" |
| `status` | Tray labels and the settings window's live profile list, both fed by the typed `Connection.State()` snapshot and lifecycle events |
| `browser` | "Open in browser", per-tunnel browser profile settings and reset, and the settings window's "Browser profile cleanup" (`GET /api/browser-profiles`, `POST /api/browser-profiles/clean`) |

## Live connection state

The settings API exposes a profile's `connection` only while it has a live
client handle. This is a typed `client.ConnectionState` snapshot, refreshed
on each API read and manager event. It carries the connection and
authentication method, actual tunnel listeners, machine-readable and display
transport state, reconnect attempt/error/retry timing, session expiry,
latency, reconnection count, and non-secret security state (negotiated
transport capabilities, explicit insecure-TLS use, and listener bind
address). The GUI does not parse client logs for any connection state.

Established profiles use the shared [network recovery behavior](CLIENT.md#recovery-after-network-changes),
including bounded control requests and idle WebSocket heartbeat detection.
Initial connection failures still require another Connect attempt.

## PuTTY private keys

Select an OpenSSH/PEM key or a PuTTY PPK v2/v3 private key with `-i`,
`identity_file`, or the GUI key picker. Format detection uses file contents,
regardless of the filename extension. Encrypted PPK keys use the existing
passphrase prompt; the CLI requires a terminal. Default identity discovery
is unchanged; select PPK files explicitly. No conversion file is created.

## Application updates

Settings checks stable releases asynchronously once per day by default. Updates
are notifications only until you choose a download or enable automatic updates.
Verified downloads install after an orderly quit, without relaunching; **Quit and
install** warns about disconnecting tunnels. Protected installations require an
explicit administrator authorization action. See [Client updates](UPDATES.md)
for the preferences, screenshot, signing setup, recovery, and platform acceptance
checklist. Production updating remains unavailable until a public key and release
signing secret have been provisioned.

## Certificate trust dialog

The trust dialog shows the server hostname, subject, issuer, validity, and
current SHA-256 fingerprint. A changed certificate has a distinct danger
heading and displays the previous fingerprint. Advanced certificate details
expand the presented chain, SANs, serial number and algorithms. Chain entries
are diagnostic data, not evidence of CA trust. Missing metadata preserves the
existing fingerprint-only trust workflow.

For example, a changed pin with an issuer resembling Netskope shows **Server
fingerprint changed**, both fingerprints, and a warning that the connection
may be intercepted by a network security product. Legitimate rotation can
also change the pin, and issuer text alone cannot prove interception. Verify
the fingerprint with the administrator using a separate trusted channel.
Self-signed status, invalid dates and identity mismatches are separate facts.

**Reject** receives focus by default and Escape rejects the prompt. **Trust
Certificate** explicitly records the presented fingerprint and retries the
connection; it does not suppress future change warnings. OS CA trust does
not automatically approve TOFU certificates. GUI profiles and `known_servers`
keep their existing formats.

The settings API preserves `kind`, `host`, `fingerprint`, and `previous`, with
optional `certificate` and `assessment` objects on trust prompts. Certificate
strings are rendered as text, including within advanced details. HTTPS and WSS
share the verifier; relay routing and server-to-relay certificates are unchanged.
See [SECURITY.md](SECURITY.md#inspecting-certificates-and-possible-tls-interception)
for custom CA, insecure mode, and endpoint inspection limitations.

The dependency-free frontend behavior check is:

```sh
node internal/gui/webui/tests/certificate-dialog.mjs
```

## SSH identities in the settings window

Selecting a private key with the file picker copies it into the GUI's
`identities` directory next to its configuration file (normally
`~/.ntwire/identities/`). The original remains in place. The GUI displays the
copy's path and checks its format; encrypted keys are checked fully when you
enter the passphrase during connection. Alternatively, enter a path to use an
existing key in place. Save the profile after changing its identity.

Generate an identity from setup, a profile, or the Profiles panel. The GUI
shows the private and public key paths, fingerprint, and public key. Generated
private keys are unencrypted: keep them private and give only the public key to
your administrator for server authorization. Setup selects the generated key
for its connection; profile edits must be saved. Generating from the Profiles
panel lets you choose a profile or start a new one. A connected profile uses
changes on its next connection.

Expand a profile's SSH identity details to see the path selected for its next
connection, including automatic discovery, or whether forced SSO ignores SSH
keys. A key recognized locally still needs authorization on the server. Errors
identify unreadable or unsupported keys and let you retry or select another
key; an incorrect passphrase and damaged encrypted key may produce the same
error. For supported formats and conversion examples, see
[Private-key formats and conversion](CLIENT.md#private-key-formats-and-conversion).

## Outbound proxy settings

Each profile has a visible **Proxy settings** section with three choices:

- **Use system/environment proxy** (default): leaves `https_proxy` and
  `no_system_proxy` unset. Read-only diagnostics show the core process's
  HTTP(S)_PROXY and NO_PROXY variables, including lowercase variants, and
  resolve the effective proxy for this profile's server URL.
- **Custom proxy**: saves an HTTP, HTTPS, SOCKS5 or SOCKS5h URL in the profile.
  This takes precedence over the environment. SOCKS5 resolves destination
  names locally; SOCKS5h resolves them at the proxy.
- **Direct connection**: clears the custom URL and saves
  `no_system_proxy: true`, ignoring application environment proxy settings
  for HTTPS/WSS. This does not change firewall or operating-system policies.

Resolution uses the same Go HTTP environment selector as the client, including
uppercase/lowercase precedence, scheme-specific HTTP/HTTPS selection, NO_PROXY
host/port/CIDR exclusions, and automatic localhost/loopback bypass. An HTTP_PROXY
alone does not configure an HTTPS destination. Diagnostics describe the next
connection's configuration, not evidence that a proxy is reachable or in use.

Proxy settings apply to the HTTPS control channel and WSS transport. Direct
UDP and UDP-relay paths do not use this HTTP/SOCKS proxy. Choosing a proxy does
not force WSS; Auto can still select native UDP. Select WSS separately when
required by your network administrator.

All three choices survive restart in `~/.ntwire/gui.yaml`; inherited values are
never copied there. Existing profiles need no migration. The CLI's
`~/.ntwire/config.yaml` is not modified. Proxy passwords are stored in the
profile file (mode `0600`), so protect that file and its backups. API responses,
SSE events and diagnostics mask URL passwords. The replacement URL input is
write-only: leave it blank to retain a saved URL, enter a complete URL to replace
its credentials, or enter a URL without userinfo to clear credentials. Switching
to environment or direct clears the saved URL.

Opening the editor or selecting **Refresh proxy diagnostics** reads metadata
from the running core, never the browser or secondary window process. Environment
changes made outside the app do not propagate to an already-running core; quit
and restart ntwire-gui with the intended launch environment. Go caches proxy
environment selection for the life of that process.

Saving does not interrupt an active connection or its automatic recovery. If
its proxy settings differ from the saved profile, the GUI displays **Proxy
settings saved. Reconnect this profile to apply the changes.** Disconnect and
connect that profile when convenient. The live transport status continues to
describe the active connection.

### Corporate proxy environments

Use the proxy URL and NO_PROXY exclusions provided by your administrator. A GUI
launched from the desktop may inherit a different environment than a terminal;
check the core's displayed defaults. Use Custom when a profile requires a
specific proxy. TLS verification and certificate pinning still apply through
proxies; coordinate certificate trust with your administrator. Proxy settings
do not disable, evade or override corporate security controls.

### Smart Proxy direct routes and ASN rules

In **Destination rules**, choose an ntwire route, **Direct client connection**, or **Deny**. Enter multiple ASNs separated by commas or spaces. You can include the `AS` prefix. The unmatched action applies after the ordered rules. In **ASN settings**, review the shared database coverage and refresh status, and set an explicit DNS scope before using client or tunnel hostname classification.

A direct-only group can be enabled with no tunnels. It still uses the local proxy listener and exposes the client’s native source IP to the destination. The live dashboard shows direct TCP and UDP traffic as **DIRECT (client)** alongside tunnel traffic. Direct traffic has no tunnel preference or exclusion control.

The profile security settings include managed mode, an independent origin fingerprint and an SSH companion key path. The local connection status exposes the effective WireGuard state. [Security states and recovery](POST-QUANTUM-SECURITY.md#key-lifetime-status-and-recovery)
