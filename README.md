# Vibedeck

A MoonDeck fork built around **Nonary's Vibepollo and VRR Moonlight**. Launch
Steam games through the existing MoonDeck Buddy workflow, with streaming
settings selected automatically for your current screen and Ethernet/Wi-Fi
connection.

## What it adds

- PyroWave, AV1, HEVC and H.264 selection.
- Display-linked profiles for resolution, FPS, HDR, bitrate, codec, chroma,
  VRR pacing, VRR smoothing, microstutter absorption, V-sync and frame pacing.
- Ethernet/Wi-Fi overrides for the host and for each screen.
- Pause automatic Wi-Fi background scanning during streams and restore its
  previous runtime setting when they end, including crashes and cancellation.
- Force Moonlight's performance stats overlay on or off, independently of
  other streaming overrides.
- Clear Defaults / Wi-Fi / Ethernet editing tabs, inherited values with their
  sources, and a read-only preview for the next connection.
- Route-based transport detection, plus manual selection for VPNs or unusual
  networks. Detection follows the host address configured in Vibedeck.
- Explicit Nonary Flatpak `master` selection, or a custom AppImage/executable.
- Compatibility checks for requested PyroWave/VRR options, and separate
  settings with a one-time import of existing MoonDeck pairing and profiles.

**0.1.8 targets the SteamRT3 client and Decky 4.** It retains sleep/resume
notifications using Decky's scope-aware module lookup. Use a SteamRT3-compatible
Decky build (4.0.0-pre1 or newer); older Decky builds lack the required API.
End-to-end streaming must still be checked on your Deck/TV setup.
See [scope](docs/SCOPE.md) and [verification](docs/TESTING.md).

## Install

1. Keep [Nonary/Vibepollo](https://github.com/Nonary/Vibepollo) and the standard
   [MoonDeck Buddy](https://github.com/FrogTheFrog/moondeck-buddy) on the host.
   Buddy API 9 is retained; no Buddy fork is needed.
2. Install [Nonary's VRR Moonlight](https://github.com/Nonary/moonlight-qt/releases)
   on the client. Pair it with Vibepollo and test a normal stream first. Its
   Flatpak uses `com.moonlight_stream.Moonlight` on branch `master`.
3. Disable upstream MoonDeck in Decky. Both plugins use the same Steam
   shortcuts and should not run together.
4. Download `vibedeck.zip` from this repository's **Releases**, or the
   `vibedeck` artifact in a successful **Actions** run. Extract an Actions
   artifact first to get the inner plugin ZIP. In Decky's developer settings,
   use **Install Plugin from ZIP File** and select `vibedeck.zip`.
5. Restart Steam. Open **Vibedeck → Moonlight Settings**. For an AppImage,
   enable the custom executable option and browse to Nonary's VRR AppImage.
   Otherwise Vibedeck explicitly launches the Flatpak's `master` branch.
6. Install the Wi-Fi background-scan helper once from a terminal on the Deck:

   ```sh
   sudo python3 ~/homebrew/plugins/vibedeck/install-wifi-scan.py --user "$USER"
   ```

   The helper is installed as root-owned systemd services; Vibedeck and
   Moonlight still run as your normal user. Run the installer again after a
   helper update. Streaming fails with setup instructions if it is unavailable.

### Wi-Fi background scanning

Before launching a stream, the helper temporarily clears the connected
network's `wpa_supplicant` background-scan setting. It does not reconnect Wi-Fi,
change saved profiles, or change Wi-Fi power saving. The previous value is
restored after the last owned stream ends, including failed starts, cancellation,
suspend, runner crashes and plugin unload. systemd also restores it if the
helper crashes. If the network changes mid-stream, the owned stream stops rather
than continuing without scan protection.

This pauses automatic background scans, not explicit scans requested by other
apps or firmware. Roaming discovery is reduced during streaming; scans needed
for connection recovery are not globally blocked. This is not proof that scans
caused a particular lag spike: check Moonlight's network and frame-pacing stats.

Existing settings are imported from `~/.config/moondeck/settings.json` into
`~/.config/vibedeck/settings.json` on first use. The original file is left
untouched and the Buddy client ID is preserved. Imported Steam shortcuts are
rebound to this plugin's runner on first launch.

### Flatpak HDR on Bazzite

If Moonlight requests HDR but logs **No suitable HDR-capable Vulkan devices
found**, its Gamescope WSI layer may not be loading. Some Flatpak manifests
assume `/usr/lib`, while Fedora/Bazzite provides the library in `/usr/lib64`;
the host layer can also require newer C++ symbols than the app runtime supplies.

Run this as your normal Deck user, **without sudo**:

```sh
python3 ~/homebrew/plugins/vibedeck/repair-flatpak-hdr.py
```

The command checks library compatibility inside Moonlight's actual runtime,
then writes a reversible, app-specific Vulkan manifest. Vibedeck's built-in
Flatpak launcher supplies the matching C++ runtime only to that app, preserving
other preloads. It does not replace glibc, system packages or Flatpak deployment
files, and does not change pairing or streaming settings. Custom executables
are untouched. Re-run the repair after updating Moonlight or Gamescope.

This takes effect on a new Moonlight launch, not in an already-running renderer.
HDR, SDR and inherited choices are preserved; the repair does not force
HDR or fake Steam's HDR status. Steam's HDR brightness range requires actual HDR
presentation, not just 10-bit decoding or the `--hdr` option. A layer-load check
alone is not proof of the displayed picture's HDR signal.

To remove only Vibedeck's repair:

```sh
python3 ~/homebrew/plugins/vibedeck/repair-flatpak-hdr.py --remove
```


## Set profiles once

In **Moonlight Settings**, enable **Use Vibedeck streaming profiles**, add named
**Screen profiles**, and link each screen to its profile. Open a screen profile:

- **Defaults** supplies settings for both networks unless a network override
  is set. Blank fields inherit the shared defaults for this host.
- **Wi-Fi** and **Ethernet** contain overrides for this screen on that network.
  Leave a field blank or select **Inherit** to keep the inherited value shown
  beside it, such as `Inherited: 40 Mbps — screen defaults` or
  `Inherited: AV1 — shared Wi-Fi override`.
- **Save profile — all tabs** saves the screen defaults and both network variants.
  The per-network summaries include all shared and screen overrides.

**Connection for the next stream** is the single place to select Automatic or a
forced network profile. It shows the detected route, the chosen network settings
and the linked or fallback screen profile. Editing a Wi-Fi/Ethernet tab does not
select it for streaming. A forced profile chooses settings; it does not move
traffic onto that network. The detected route refreshes every 15 seconds or with
**Refresh connection**, and the runner checks it again at launch/resume.

**Advanced shared settings** groups the existing host defaults and shared network
overrides. These apply to all screens on this host. Collapsing the controls does
not disable them; configured shared overrides also appear in the connection
summary. Inherited previews inside Advanced identify the screen they refer to,
and warn when that screen's network override replaces a shared value.

Later non-inherited values win:

**Host defaults → display profile → host network overrides → display network overrides.**

Version 0.1.4 reuses the existing settings fields and preserves this priority.
No settings migration or reset is performed: saved values, explicit off choices,
blank inheritance, screen links, pairing, network mode and performance stats are
retained. Requested previews leave unknown Moonlight defaults/automatic values
unspecified; actual negotiated settings remain available in Moonlight's stats.

For example, configure Ethernet to request PyroWave/4:4:4 at a bitrate your
wired LAN can sustain, and Wi-Fi to request AV1/4:2:0 at a lower bitrate. Each
screen can have its own HDR, FPS and VRR settings. The controls request these
features; hardware and the client/host determine what can actually be used.
PyroWave's calibration and FEC remain under Nonary's client/host control.

Bitrate fields accept up to **3000000 kbps (3 Gbps)**, matching Nonary
Moonlight's PyroWave slider. For example, **1000000 kbps is 1 Gbps**. For
PyroWave, copy the bitrate from Moonlight's calibration for that display and
network. Vibedeck passes an explicit bitrate unchanged; a blank field inherits
the earlier layer. Nonary's client and host still handle packet pacing and FEC.
Version 0.1.3 removes the previous 500 Mbps limit from display and network profiles.

Profiles apply at stream start. Network selection is refreshed on resume.
Reconnect after changing screens while suspended or changing codec/chroma
settings; active streams do not switch codecs when a cable changes.

## Build

```sh
git clone --recurse-submodules https://github.com/LLJY/Vibedeck.git
cd Vibedeck
pnpm install --frozen-lockfile
pnpm run test
pnpm run typecheck
pnpm run test:frontend
pnpm run test:backend
pnpm run build:plugin
```

The package and checksum are written to `out/vibedeck.zip` and
`out/vibedeck.zip.sha256`. No Docker is required for this packaging step.
The fork retains upstream's vendored Python dependencies for the Decky runtime.

## Troubleshooting

- Version 0.1.7 fixes hearing the stream while the display stays on MoonDeck's
  **Running** screen. Streaming windows retain their Steam game association
  when launched through the Wi-Fi scan helper.
- If Vibedeck reports "Failed to find SleepManager!" on the SteamRT3 client,
  update to 0.1.5 and a SteamRT3-compatible Decky build, then reload the plugin.
- To check an active stream, set **Moonlight Settings → Performance stats
  overlay → Force on**, then start or reconnect the stream. This works even
  with **Pass audio, resolution and other options** switched off. Choose
  **Force off** to hide the overlay or **Use Moonlight setting** to inherit.
- Version 0.1.1 fixes imported MoonDeck shortcuts being rejected with
  "Failed to create shortcut (needs restart?)!". Update the plugin and restart
  Steam; existing shortcuts are rebound in place, preserving their IDs.
- Runner decisions and resolved profile: `/tmp/vibedeck-runner.log`.
- Moonlight output: `/tmp/vibedeck-runner-moonlight.log`.
- Backend/frontend: `/tmp/vibedeck-backend.log`, `/tmp/vibedeck-frontend.log`.
- Wi-Fi helper diagnostics: `journalctl -u vibedeck-wifi-scan.service`.
  Re-run the helper installer if streaming reports a missing helper. If restoring
  a runtime setting fails, the helper retains its recovery record and refuses
  new streams until recovery succeeds; inspect the service journal.
- A stock/older client may lack requested options. Select an up-to-date Nonary
  VRR build; the runner log identifies missing capabilities.
- Unknown routes inherit display settings. Use the manual network selector if
  a VPN, bridge or unusual NIC cannot be classified. Keep Moonlight's saved
  host endpoint consistent with the address configured in Vibedeck.
- Steam's display identity comes from the screen description and physical
  dimensions. Identical screens reporting identical identifiers share a link.
- If shaders take longer than the launch timeout, increase **Runner Settings
  → App launch** for that host.

## Credits and license

Forked from [FrogTheFrog/MoonDeck](https://github.com/FrogTheFrog/moondeck)
1.13.0, commit `00f8c31a6d9324878811178a2f8a319e4ca5c7c2`. Original code and
assets remain credited to their authors. Vibedeck is independently maintained
by Luke Richards and is not an official Nonary or MoonDeck release.

Licensed under [GNU GPLv3](LICENSE).
