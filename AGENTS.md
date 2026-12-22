# Switchyard

Android firewall built on `VpnService`, in the spirit of RethinkDNS. All device traffic goes
through a local tun; a Go engine decides what happens to each flow.

Internal names (`snf.app`, Go module `snf/core`, `SNF_*` env vars, prefs file `snf`) are the old codename; leave them.

What the app does:
- **Secure DNS for every app.** Every query on port 53, to any IP, is answered by us and forwarded over DoH, DoT or DoQ. DoT/DoQ (:853), DoH to well-known resolver IPs, and lookups of public DoH hostnames are blocked, so apps can't bypass it.
- **Per-app firewall.** Each flow is matched to its app (UID), and blocked apps get a RST or a dropped packet.
- **Ad blocking.** Domain lists (hosts, plain domains or adblock `||x^`) are downloaded and matched on the device. Blocked names get NXDOMAIN.
- **Anti-censorship.** Optional tricks: split the TLS ClientHello inside the SNI (plain, disorder, out-of-band, both, or a low-TTL fake swapped for the real bytes, after byedpi), fragment the TLS record, mangle the HTTP Host header, send a low-TTL fake before QUIC, block QUIC.
- **Activity log and custom rules.** An optional in-memory log records each decision (app, domain, IP, allow/block, and why). Your own domain allow/block rules and IP/CIDR block rules can be added straight from a log entry.
- **Optional upstream.** Traffic can go through a SOCKS5 or HTTP CONNECT proxy (TCP only; QUIC is blocked so browsers fall back to it, other UDP goes direct), or through userspace WireGuard or AmneziaWG (TCP and UDP). Saved WireGuard profiles can be switched live.
- **Tailscale.** An embedded tsnet node reaches tailnet IPs (100.64.0.0/10, fd7a:115c:a1e0::/48) for every app. It's its own switch: tailnet IPs go to Tailscale first, everything else follows the route mode, so it works alongside WireGuard or a proxy. Route mode "exit" sends the routed apps' internet through a Tailscale exit node instead; `tsNode.dial` refuses anything tsnet has no Tailscale route for, so a missing or offline exit node fails closed rather than going direct. Optional "Tailscale DNS" asks the tailnet's resolver first and falls back to the chosen provider.

## Layout

```
core/                 Go engine, bound to Java with gomobile -> app/libs/core.aar (git-ignored)
  tunnel.go           (linux) Start/Reconfigure/Stop, gVisor netstack on the tun fd, TCP/UDP forwarders, DNS serving
  flows_linux.go      registry of open flows (recheckFlows), per-app caps on lookups and UDP flows, reset
  udpnat_linux.go     one outgoing UDP socket per app socket and route (joinNAT), replies back to their flow
  routing.go          config JSON -> immutable `state` (newState), per-flow routing, dnsDecision (rule precedence)
  events.go           in-memory activity log (last 2000), IP->domain memory
  wireguard.go        wg-quick parser -> UAPI (incl. AmneziaWG Jc/S/H/I keys), amneziawg-go on its own netstack, WgHandshakeAge
  wgtun.go            that netstack; ours, because amneziawg-go's panics when a tunnel closes under load
  tailscale.go        tsnet node (tsFor), tailnet routing, Tailscale DNS with fallback, TsStatus/TsPeers/TsLogin/TsLogout
  blocklist.go        domainSet: list parsing + suffix lookup; prefixSet: your IP/CIDR rules (splitRules, IPRule)
  desync.go           SNI split, TLS record fragmentation, HTTP Host tricks (pure byte functions); sendPlan per TLS method, fake ClientHello
  desync_linux.go     socket tricks: TTL-1 disorder, MSG_OOB, fake via vmsplice page swap, fake UDP (unprivileged; direct sockets only)
  dialer.go           direct / SOCKS5 / HTTP CONNECT dialers
  routes.go           RoutesExcluding: tun routes minus the local network
  bypass.go           known DoH/DoT hostnames and resolver IPs
  callback.go         Callback interface implemented in Kotlin (UidFor, Log)
app/src/main/java/snf/app/
  FilterVpnService.kt builds the tun, hands the fd to core, implements Callback; notification with Stop/Start
  FilterTile.kt       Quick Settings toggle
  Settings.kt         SharedPreferences "snf" -> configJson(); presets; WireGuard profiles; list downloads
  MainActivity.kt     theme (Material You), Tab enum, nav scaffold
  HomeScreen.kt       power button, status notices, summary rows
  Screens.kt          shared row components + DNS / Apps screens, Privacy menu and its sub-pages
  WireGuardScreen.kt  WireGuard status, profile list, config editor
  TailscaleScreen.kt  Tailscale switch, status and sign-in, device list, collapsible control URL and auth key
  ActivityScreen.kt   log view (polls Core.events once a second), per-entry action sheet (adds rules)
  RulesScreen.kt      Custom rules: Blocked tab (domains, IPs, CIDR) and Allowed tab (domains)
build-core.sh         rebuilds app/libs/core.aar
```

## Build and test

- **Go core:**
  - `cd core && go test -race ./...` runs on macOS, because the tests avoid linux-only files.
  - `GOOS=android GOARCH=arm64 go vet ./...` also checks `tunnel.go`.
- **AAR:** run `./build-core.sh` after *any* Go change; Gradle doesn't rebuild it. It needs `gomobile` in `$(go env GOPATH)/bin`, plus the NDK.
- **App:**
  - `./gradlew installDebug`.
  - The JDK comes from `org.gradle.java.home` in `gradle.properties`, which points at Android Studio's bundled JBR, because the system JDK is too new for AGP.
- **CI:** `.github/workflows/build.yml` runs Go tests, builds the AAR, then makes a debug APK on pushes and PRs. Dependabot opens weekly update PRs for Go modules, Gradle and Actions. A `vX.Y.Z` tag (e.g. `v0.1.3`) sets `versionName` to `X.Y.Z` and `versionCode` to `X*1000000 + Y*1000 + Z`, then builds signed release APKs (arm64-v8a, x86_64 and universal) and attaches them to a GitHub release. Signing reads `SNF_KEYSTORE`, `SNF_KEYSTORE_PASSWORD`, `SNF_KEY_ALIAS` and `SNF_KEY_PASSWORD` from the environment, so it works the same locally. CI fills these from the secrets `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS` and `KEY_PASSWORD`.
- **Release APKs:** R8 is on, and core.aar ships its own keep rules (`go.**`, `snf.**`). Native libs are stored compressed (about 10 MB per ABI APK instead of about 45 MB). To test a release build on the emulator without losing app data, sign it with `~/.android/debug.keystore` through the `SNF_*` variables (password `android`, alias `androiddebugkey`) and `adb install -r` the arm64 APK; the emulator is arm64 on Apple silicon.
- **Versions:** AGP 9.5 (built-in Kotlin, so no `kotlin-android` plugin), Kotlin 2.4, Compose BOM 2026.09, minSdk 29 (for `getConnectionOwnerUid`), compileSdk 37 (required by Compose), targetSdk 36.
- **On-device testing (emulator `emulator-5554`, Play image, so no root and no tcpdump):**
  - `adb shell appops set dev.ohaiibuzzle.switchyard ACTIVATE_VPN allow` skips the VPN consent dialog. Reinstalling stops the VPN; tap the power button again.
  - `adb shell` runs as `com.android.shell` (uid 2000). Its traffic goes through the VPN, so `curl` and `nc -u -q3 -W3` work as test clients. `ping` doesn't: the engine drops ICMP (except to the skipped local network).
  - `uiautomator dump` exposes merged Compose nodes. Empty text fields don't expose their label, so tap them by coordinates.
  - Settings can be read with `adb exec-out run-as dev.ohaiibuzzle.switchyard cat shared_prefs/snf.xml`. They can be written with `adb exec-in run-as dev.ohaiibuzzle.switchyard sh -c 'cat > shared_prefs/snf.xml'` after `am force-stop`.
  - The emulator's NAT re-joins TCP streams, so TCP segment splits can't be seen from the host. TLS record changes can.

## How it fits together

- **Our app excludes itself from the VPN** (`addDisallowedApplication(self)`). The engine's sockets therefore go straight out, with no `protect()` needed.
- **Local network:** with "Skip local network" (default off), the tun routes are everything except the LAN subnets, link-local, multicast and broadcast. `RoutesExcluding` in `routes.go` computes them, because `Builder.excludeRoute` needs Android 13. LAN traffic bypasses app blocking and the log.
- **IPv6:** the VPN only advertises v6 if the underlying network has a global v6 address. Otherwise Android blocks v6 for VPN users and apps fall back to v4 fast.
- **Settings to engine:**
  - `Settings.configJson()` produces one JSON string, and Go parses it into an immutable `state`, swapped atomically.
  - Only malformed JSON or an unknown `routeMode` fails `newState`. A selected part that can't run (DNS, proxy, WireGuard, Tailscale) refuses its own traffic and is listed in `Problems`, which feeds the notices on Home, so a bad setting never costs the rest of the firewall. Nothing after a tunnel swap may return an error.
  - `routeMode` (off, proxy, wg, exit) is the one choice of route, passed through as saved; `state.route` is the only place that picks a flow's path.
  - `Reconfigure` applies changes live. `recheckFlows` judges open flows again: newly blocked ones are cut, and swallowed UDP flows are let go once allowed. Open flows keep their route.
  - The WireGuard tunnel is reused when its config text is unchanged, so unrelated toggles don't drop VPN connections.
- **TCP flows:** the engine dials the destination *before* accepting the app's connection, so a failed dial becomes a clean RST. Desync only touches the client's first flight of data. Socket tricks need a real `*net.TCPConn`/`*net.UDPConn`, so WireGuard and Tailscale flows get a plain write. `desync_linux_test.go` runs in CI; to check it on the Android kernel, `GOOS=android GOARCH=arm64 CGO_ENABLED=0 go test -c`, push it and run it via `adb shell`.
- **Broken connections stay broken:** a reset or timeout on one side is passed on as a reset (`reset`), so cut-off data never looks complete.
- **UDP flows:** gVisor gives us one flow per destination, each judged by the firewall, but all flows of an app socket share one outgoing socket (`udpNAT`), so every server sees the same port and direct connections between apps work. Only addresses the app has a flow to can answer. A quiet flow lasts 5 minutes (DNS and blocked ones 1), and an app at `maxUDPFlows` loses its idlest. All apps share that cap while nothing needs owners (`needsUID`), a trade-off for battery: looking up every UDP flow's owner costs a binder call each. Tailscale UDP still uses a socket per destination.
- **Logging:**
  - It's off unless `log` is set in the config; then `record()` returns after one atomic load.
  - Kotlin polls `Events(afterSeq)`. Sequence numbers never reset within the process, so a VPN restart doesn't confuse the poller. `Stop()` clears the log.
- **Domain decisions:** `dnsDecision` applies, in order: your rules (the most specific one wins, so a site can be allowed and one part of it blocked, or the reverse), ad lists, the DNS-bypass list. `Settings.rule` mirrors this for the UI. Rules act **only at DNS time**, so apps holding a cached answer keep connecting until the TTL expires.
- **IP rules:** block-only, global, stored alongside the block domains (core's `splitRules` separates them), checked per flow in `verdict` (port 53 exempt, since we answer DNS ourselves). Bad entries are skipped, not fatal.
- **Block lists:** every download goes through `FilterVpnService.syncLists`, one at a time on its own executor (never `engine`). The engine starts on the lists already on disk; while it runs, an hourly check fetches missing or day-old lists, and enabling a list fetches it right away. A download writes the `listsAt` pref, so the usual prefs listener refreshes the UI and reconfigures; a failed one changes nothing.
- **Unknown owner:** an app that sends UDP and closes the socket at once is gone before the UID lookup (-1). While any app is blocked, or only picked apps are routed, `blockReason` drops such flows (port 53 exempt), including those of apps that aren't blocked.
- **WireGuard** handshakes lazily, so `startWG` sends one keepalive per peer to bring it up straight away. Endpoint names are looked up only in the background (`connectLater`, retrying), so Always-on at boot still filters. The selected profile is the only truth: one that can't run (or none, in mode `wg`) becomes a tunnel with `err` set, which refuses the flows routed to it while everything else keeps working. The parser rejects unknown settings, since a misspelled `AllowedIPs` would bypass the tunnel. As in WireGuard's Windows and Android apps, a single peer with a `/0` claims all traffic, so a v4-only tunnel refuses v6 instead of leaking it; `/1` halves opt out.
- **UI state:**
  - `Settings` exposes typed properties (`s.adblock`, `s.blockedUids`, …). Every read touches a Compose state counter that a prefs listener bumps, so composables recompose on any settings change. No manual re-keying.
  - Multi-key writes (`setDns`, `setAccess`, `setRule`, `saveWg`) are one `edit()`.
  - Settings read only when the tun is built (`RESTART_KEYS`: per-app bypass, skip local network) restart the VPN instead of reconfiguring it.
  - Screens just write `Settings`. Its prefs listener calls `FilterVpnService.reconfigure`, which merges a burst of writes into one reconfigure. A list download writes `listsAt` so it takes the same path.
  - Engine start, reconfigure and stop all run on one single-thread executor in `FilterVpnService`, so they apply in order. `starting`, `running` and `lastError` are Compose state; the UI reads them directly.
  - Tabs are the `Tab` enum. `rememberSaveableStateHolder` keeps each tab's scroll position. Sub-pages (Activity, Custom rules, Ad blocking, Disguise, Route) are the `Page` enum, opened over a tab with a back arrow.

## Gotchas

- **`fdbased` doesn't close the tun fd;** `Stop()` closes it, parking its number on `/dev/null` for 10 seconds because late replies may still be written to it.
- **Linux-only code:** `tunnel.go` is `//go:build linux` because gVisor's fdbased only builds on Linux. Logic you want to unit-test on macOS goes in untagged files.
- **gomobile dependency:** `go mod tidy` used to drop `golang.org/x/mobile`. It's now pinned with a `tool` line in `core/go.mod`; keep it.
- **`AAPT2 Daemon startup failed`:** run `./gradlew --stop` and retry.
- **WireGuard config storage:** configs (which include private keys) live in prefs; `allowBackup="false"` keeps them out of cloud backups. The pre-profiles `wgConf` key is removed on the next profile write.
- **Blocking DNS providers:** AdGuard DNS (and similar) block ads themselves and answer with `0.0.0.0`. An "allow" rule can't override that; switch provider.
- **Android Private DNS** set to a specific hostname conflicts with our :853 block, so Home shows a warning.
- **Tailscale on Android:**
  - Apps can't call `net.Interfaces`, so `tailscale.go` registers its own getter. Tailscale's `androidbin` fallback skips cgo builds like ours.
  - There's no `$HOME` or `$TMPDIR`, so `TS_LOGS_DIR` must point at the state dir, or tsnet panics on start.
  - `envknob.SetNoLogsNoSupport()` stops log uploads to Tailscale. Log buffers still rotate locally under `files/tailscale`.
  - tsnet can't see Android's DNS servers, so its resolver fails public names unless the tailnet sets global nameservers. That's why Tailscale DNS falls back to the provider.
- **`VpnService.isAlwaysOn`** is false until our tunnel is established, so read it after `establish()`, not in `onStartCommand`.

## Conventions

- **Commits:** Conventional Commits (`feat(core): …`, `fix(app): …`, `build: …`), short subjects, no long bodies.
- **Smallest change that fully works:** known limits get a `// shortcut: <limit>, <when to upgrade>` comment; list them with `grep -rn "shortcut:"`.
- **UI copy:** terse. Only add a subtitle when it says something the title can't (a choice, a status, or a surprising caveat).
- **Tests:** non-trivial logic leaves a test, especially byte-level protocol code and anything security-related.
