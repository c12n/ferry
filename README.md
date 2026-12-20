<p align="center">
  <img src="Sources/Assets.xcassets/AppIcon.appiconset/icon-1024.png" width="120" alt="Ferry app icon">
</p>

<h1 align="center">Ferry</h1>

<p align="center">Download Ferry on your iPhone, then any device that can install the WireGuard app or use the WireGuard protocol can use your hotspot | even when your cellular plan blocks or slows down Personal Hotspot.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-iOS%2017%2B-0B7285" alt="Platform: iOS 17+">
  <a href="https://github.com/c12n/ferry/releases/latest"><img src="https://img.shields.io/github/v/release/c12n/ferry?label=Latest%20release&color=0B7285" alt="Latest release"></a>
  <a href="https://github.com/c12n/ferry/releases"><img src="https://img.shields.io/github/downloads/c12n/ferry/total?label=Downloads&color=0B7285" alt="Downloads"></a>
  <img src="https://img.shields.io/github/license/c12n/ferry?color=0B7285" alt="License: MIT">
</p>

<p align="center">
  📥 <a href="https://github.com/c12n/ferry/releases/latest"><b>Download v1.4.0</b></a> | 🧭 <a href="#-how-it-works"><b>How it works</b></a> | ❓ <a href="#-faq"><b>FAQ</b></a> | 🐛 <a href="https://github.com/c12n/ferry/issues"><b>Report an issue</b></a>
</p>

`v1.4.0` | Latest release | Everything upstream Tether added since v1.2.0, rolled in: IPv6-only carrier support, a browser config page for adding devices, DNS through Ferry with your choice of resolver, share only through your VPN, local-network blocking, a proxy for paired devices that cannot run WireGuard, connection quality and carrier ping, share only while charging, Shortcuts device actions, restore preview, dark and tinted icons, and privacy manifests. Plus a full three-model code audit with every confirmed bug fixed: approval and guest codes can no longer pass traffic before approval, guests cannot reach the iPhone itself, usage history cannot be wiped by a locked phone, and a plain backup file can no longer replace your keys. Bundle ID unchanged, so paired devices, settings and usage carry over.

`v1.2.0` | Ten additions: approve-new-device mode, a Control Center and Lock Screen control plus interactive widget buttons, per-device speed limits, a billing cycle with a monthly cap and warnings, per-day usage history with a chart and CSV export, encrypted backup and restore, a session summary when sharing stops, timed pauses that end on their own, an Apple Watch companion, and one-time guest codes. Bundle ID unchanged, so paired devices, settings and usage carry over.

`v1.1.1` | Tether is now called Ferry: same app, new name, to avoid confusion with other products called Tether. Bundle ID unchanged, so paired devices, settings and usage carry over.

`v1.1.0` | Shipped as Tether | the upstream app by Viktor Svirsky, packaged as an unsigned IPA, plus this fork's additions: per-device usage and data caps, a Live Activity and widget, guest devices, notifications, a speed history graph, diagnostics and a battery guard.

`v1.0.0` | First sideload release of this fork | the upstream app by Viktor Svirsky, packaged as an unsigned IPA you can sign and install yourself.

> [!NOTE]
> **Fork.** This repository is a fork of [viktor-svirsky/tether](https://github.com/viktor-svirsky/tether). The app is upstream's work; this fork was previously named Tether as well and is now called Ferry. This fork sets a fork bundle ID (`com.c12n.tether`), removes the upstream self-hosted CI, and builds an unsigned IPA on GitHub Actions. The original README is kept in this repo's history.

---

## 📱 Screenshots

| ![Ferry sharing with an iPad](docs/sharing.png) | ![Ferry with the hotspot on and a QR code for the first device](docs/add-device.png) |
| :---: | :---: |
| **Sharing with an iPad, with live speeds and the device list** | **Hotspot on, with a QR code ready for the next device** |

---

## 🌟 Features

| **Sharing that looks like phone traffic**<br>Carriers can tell when traffic comes from a hotspot client, and some plans block it or slow it to a crawl. Ferry makes the connections itself, so shared traffic leaves from the iPhone like the phone's own traffic. | **Pairing by QR code**<br>The main screen always shows a QR code for the next device. Scan it with the free WireGuard app, and the device appears in the list by itself the first time it connects. |
| :--- | :--- |
| **One key per device**<br>Every iPad, Mac or router gets its own WireGuard key. Removing a device in Ferry locks that device out without touching the others, and renaming a device is one tap on its name. | **Everything passes through**<br>Calls and games included. WireGuard's own code decrypts the traffic and a small TCP/IP stack inside Ferry makes each connection again from the iPhone. UDP behaves like a full cone NAT, so peer to peer apps can connect directly. |
| **Works with any WireGuard device**<br>If it runs WireGuard, it can share through Ferry: iPhone, iPad and Android phones and tablets, Mac and Windows computers, Linux machines, and routers with WireGuard built in or running OpenWrt, including GL.iNet and UniFi travel routers. A travel router joins as one client, and every device behind it shares through it too. Ferry notices router client traffic by itself and lets it through. | **Start it from Shortcuts**<br>Two actions with nothing to set up: **Start Ferry** wakes the app in the background, and **Is Ferry Sharing?** answers true or false for an If. Ask Siri, use Spotlight, or put a "Hotspot" shortcut on the Action button. |
| **Stays alive in the background**<br>Ferry plays silent audio so iOS does not suspend it while you share. It mixes with other audio, so your music keeps playing, and it picks up again after a call or Siri. With no device on the hotspot for your idle timeout (5, 10 or 30 minutes, or never; 10 by default) it stops to save battery. | **Private by design**<br>Ferry only listens on the hotspot network, never on other Wi-Fi. There are no accounts, no analytics and no telemetry, and your device keys stay on the iPhone. |
| **Your iPhone VPN covers your devices**<br>Devices reach whatever the iPhone reaches, private networks included. If the iPhone runs a VPN, shared traffic goes through that VPN too. | **No VPN entitlement, no jailbreak**<br>Ferry is a normal app with a WireGuard server inside it. It needs no network extension entitlement and no jailbreak, which is also why it can be sideloaded with a free Apple ID. |
| **Per-device usage and data caps**<br>Every device shows what it has used this session, today and all time, right in the device list and on its detail screen. Set a daily cap per device (500 MB to 10 GB) and that device pauses by itself when it hits the cap, then comes back the next day. | **Live Activity and widget**<br>Sharing status, connected devices, live download and upload speeds and today's usage on the Lock Screen and in the Dynamic Island, plus a Home Screen widget. If a re-sign breaks the App Group, the widget falls back to an "Open Ferry" placeholder instead of failing. |
| **Guest devices, pause and resume**<br>Make any device a guest for 1 hour, 4 hours or 24 hours and it is removed by itself when the time is up, key and all. Pause any device to cut it off without removing it, and resume it whenever you like. | **Notifications**<br>Get told when a device connects or disconnects, when a device hits its data cap, when sharing stops on its own, and when the battery guard is about to act. Each kind can be turned off in Settings. |
| **Richer device details**<br>Each device shows its last WireGuard handshake, when it was last seen, and its own live speed, and you can tag it as an iPhone, iPad, Mac, Windows PC, router or other device so the list shows the right icon. Devices paired on v1.0.0 keep working; the new details fill in by themselves. | **Speed history graph**<br>A graph of this session's download and upload speeds, sampled as you share. It is kept for the session only and starts empty on each launch. |
| **Diagnostics**<br>One screen checks the hotspot interface, the WireGuard server, internet reachability, the keep-alive, the battery and thermal state, and how many days this build has left, each as OK, warning or failed, with a plain text summary you can share. | **Battery guard**<br>Optionally stop sharing at 20, 30, 40 or 50% battery while the iPhone is unplugged, with a warning 10 points earlier and a Resume button afterwards. Plugging in disables it, and it picks sharing back up as the battery recovers. |
| **Approve new devices**<br>With approval mode on, a device that connects with the QR code waits, passing no traffic at all, until you approve it, from the app or from the notification's Approve button. Denying removes it and refuses its key for good. | **Control Center, Lock Screen and widget controls**<br>On iOS 18, Ferry is a Control Center and Lock Screen control, and the widget has Start and Stop buttons. The control only shows Ferry as on while the app is actually alive and sharing. |
| **Per-device speed limits**<br>Cap a device's download and upload separately, from 1 to 50 Mbit/s, enforced where the traffic is forwarded. The device's shown speed is the limited, measured one. | **Billing cycle and monthly cap**<br>Pick the day your cycle starts and a monthly cap across all devices. Ferry warns at 80% and pauses every device at 100% until the next cycle. |
| **Usage history and CSV**<br>Per-day usage per device, kept for about a year, with a stacked chart of the last 30 days and a CSV export that opens in any spreadsheet. | **Encrypted backup and restore**<br>Back up the server key, devices, settings and the denied list into one file, encrypted with a password you choose. Restore replaces the setup; denied keys stay denied. |
| **Session summary**<br>When sharing stops, you get the session at a glance: how long it ran, how many devices used data and how much. On the Lock Screen for a while, or as a notification when Ferry was in the background. | **Timed pause**<br>Pause a device for 15 minutes, an hour, until tomorrow, or until you resume it. A timed pause ends by itself, by the clock, even if Ferry is suspended at the time. |
| **Apple Watch companion**<br>Sharing state, connected devices, live speeds while the watch app is open, and a Stop button. The Live Activity also appears in the watch's Smart Stack on watchOS 11. | **One-time guest codes**<br>A QR code that works once, for one device, and only for 10 minutes: whoever uses it gets 4 hours. The code cannot be shown again, is hidden while the screen is recorded, and a code that lapses unused can never be used. |
| **IPv6-only carriers**<br>On carriers that hand the hotspot an IPv6 address only, Ferry listens there too and the QR code and config page point devices at the right place. A device holding an old config is told it needs a new one instead of failing quietly. | **Add a device from its browser**<br>Join the hotspot, open the config page on the device itself, and download its ready-made WireGuard config. No camera needed, and the page only ever hands out the next device's config while you have Add open. |
| **DNS through Ferry**<br>Devices ask Ferry for DNS, and Ferry asks the resolver you pick: Cloudflare, Cloudflare malware filtering, Quad9, AdGuard, your own Control D profile, or an address you type. A paused or capped device gets no answers. | **Share only through your VPN**<br>Optionally, devices only get internet while the iPhone's VPN is actually carrying traffic. If the VPN drops, sharing holds instead of leaking around it. |
| **Local networks stay private**<br>Optionally keep shared devices out of your home network while they use your internet. The iPhone itself, hotspot neighbours and tunnel addresses are always out of reach. | **Proxy for paired devices**<br>For a device that cannot run WireGuard, Ferry can run an HTTP and SOCKS5 proxy on the hotspot, with a PAC file for automatic setup. Only paired, approved devices may use it, and approval, pause, caps and speed limits apply exactly as they do to the tunnel. Off by default. |
| **Connection quality**<br>Each device shows its link quality to the iPhone, and the main screen shows carrier ping, jitter and loss, so a slow session can be blamed on the right hop. | **Share only while charging**<br>The battery guard gains a strictest setting: sharing stops when you unplug and picks back up when you plug in again. |

---

## 🧭 How It Works

```
iPad, Mac or router  --hotspot-->  Ferry on iPhone  --cellular-->  internet
   (WireGuard client)
```

Ferry runs a WireGuard server on UDP port 51820 on the hotspot address `172.20.10.1`. A client device still joins your Personal Hotspot, but instead of sending its traffic straight out, its WireGuard client hands the traffic to Ferry. The WireGuard server is built from wireguard-go with a gVisor TCP/IP stack, and Ferry re-originates every connection from the iPhone itself.

---

## 📋 Requirements

- An iPhone with Personal Hotspot and a cellular data plan, running iOS 17 or later
- A WireGuard client on each device you want to share with | the free WireGuard app on iPad, iPhone or Mac, or the built-in client on most travel routers
- A sideloading tool (SideStore, AltStore, Feather or Sideloadly) or a Mac with Xcode to install the app

---

## 🚀 Installation

### iOS

**Sideload**

1. Download `Ferry.ipa` from the [latest release](https://github.com/c12n/ferry/releases/latest).
2. Install it with SideStore, AltStore, Feather or Sideloadly, signed with your own Apple ID.
3. The first time, trust your developer certificate: Settings, then General, then VPN and Device Management, then your Apple ID, then Trust.
4. Open Ferry. It waits for Personal Hotspot and starts by itself when the hotspot is on. You can leave it in the background.

> [!TIP]
> Signed with a free Apple ID, the app stops opening after 7 days. Ferry warns you on its main screen when three days or less are left. Reinstall the IPA before then; your devices and settings stay.

**Build it yourself**

1. Install XcodeGen and Go: `brew install xcodegen go`.
2. Open `project.yml` and set `DEVELOPMENT_TEAM` to your own team ID, and `APP_BUNDLE_ID` to something unique like `com.yourname.ferry`.
3. Run `xcodegen generate`, then build and install with `xcodebuild` and `xcrun devicectl` as described in the upstream README history.

---

## 🔗 Connect a Device

If it runs WireGuard, it can share through Ferry. WireGuard has official apps for iOS, Android, macOS and Windows, clients for Linux and the BSDs, and built-in or add-on support on many routers, including GL.iNet, UniFi and anything running OpenWrt. A device with no WireGuard client can still join the hotspot the normal way; it just shares as regular hotspot traffic instead of through Ferry.

- **iPad, iPhone or Android:** install the free WireGuard app, tap +, then Create from QR code, and scan the code on Ferry's screen. On Apple devices, edit the tunnel and turn On-Demand on for Wi-Fi, only for your iPhone's hotspot name, then join the hotspot. The tunnel turns itself on at the hotspot and off everywhere else.
- **Mac or Windows:** use "Share as a file, for a Mac or a router" under the code (AirDrop works for a Mac) and Import Tunnel(s) from File in the WireGuard app, since a computer cannot scan the iPhone's screen.
- **Travel router:** add a WireGuard client in the router's VPN settings from the shared file, connect the router to the iPhone by USB or the hotspot, and turn its VPN on. On other networks, turn the router's VPN off.

---

## 🗺️ Roadmap

**v1.1.0 | shipped 2026-11-06**

- Per-device data usage with daily caps that pause a device when it hits its limit
- A Live Activity and a Home Screen widget with sharing status, device count and live speeds
- Guest devices that expire after 1 hour, 4 hours or 24 hours, plus pause and resume for any device
- Notifications when a device joins or leaves, and an alert if sharing stops unexpectedly
- Richer device details | last handshake, per-device speed, last seen, and device type icons
- An adjustable idle timeout | 5, 10 or 30 minutes, or never
- A speed history graph for the current sharing session
- A diagnostics screen with a shareable log
- A battery guard that can stop sharing at a level you choose

**v1.2.0**

- Approve-new-device mode, with Approve and Deny on the notification itself
- A Control Center and Lock Screen control (iOS 18), plus Start and Stop buttons in the widget
- Per-device download and upload speed limits
- A billing cycle with a monthly cap, an 80% warning and a pause at 100%
- Per-day usage history with a chart and a CSV export
- Encrypted backup and restore
- A session summary when sharing stops
- Timed pauses: 15 minutes, 1 hour, until tomorrow, or until resumed
- An Apple Watch companion (status and Stop), and the Live Activity in the watch Smart Stack
- One-time guest codes: one device, 10 minutes to use, 4 hours of access

**v1.4.0**

- Everything upstream Tether added since v1.2.0, rolled in and adapted to Ferry's rules
- IPv6-only carrier support, with stale configs called out instead of failing quietly
- Add a device from its own browser: join the hotspot, open the config page, download the config
- DNS through Ferry, with Cloudflare, Quad9, AdGuard, Control D or your own resolver
- Share only through your VPN, and optionally keep shared devices out of your local networks
- A proxy for paired devices that cannot run WireGuard: HTTP and SOCKS5 with a PAC file, off by default, governed by the same approval, pause, caps and speed limits as the tunnel
- Connection quality per device, plus carrier ping, jitter and loss
- Share only while charging, Shortcuts actions to list, pause and resume devices, restore preview, open a backup from Files, Mail or AirDrop, dark and tinted icons, privacy manifests, accessibility fixes
- A full three-model code audit (ChatGPT, Claude and Gemini) with every confirmed bug fixed, including approval and guest-code bypasses, guest isolation gaps, usage-history loss on a locked phone, and backup files that could replace keys or crash the app

Nothing further is announced yet. Ideas are welcome in [Issues](https://github.com/c12n/ferry/issues).

---

## ⚠️ Known Issues

- **Free profile expiry:** signed with a free Apple ID, the app stops opening after 7 days. Reinstalling the IPA restarts the week, and your paired devices survive.
- **Idle suspension:** once no device has been on the hotspot for your idle timeout (10 minutes by default), iOS suspends Ferry. Open it again, or run **Start Ferry**, before turning the hotspot back on, and after a restart.
- **Your carrier can still notice:** Ferry hides where the traffic comes from, not what it is. A Mac's software updates or an iPad's apps still look like a Mac or an iPad to a carrier that looks closely. Many carrier contracts do not allow tethering workarounds, and a carrier can slow down or close a line that breaks them. Check yours. Using Ferry is your call and your risk.
- **Not for the App Store:** Apple does not allow the silent audio keep-alive trick, so Ferry is distributed as a sideload build only.

---

## ⚖️ Disclaimer

Ferry is provided as is, without any warranty of any kind, and you use it entirely at your own risk. In plain terms:

- **Your carrier, your responsibility.** The maintainer of this fork is not responsible for any penalties, fines, fees or charges, throttling or speed reductions, warnings, or suspension or termination of your mobile service, and not for the loss of your plan, your number or any promotional pricing, or any other issue you may encounter with your carrier or any other provider as a result of using Ferry.
- **Your plan's terms apply.** Many mobile plans restrict tethering or hotspot sharing, or allow only a limited amount of it, and using a workaround can breach your contract. Data used by devices sharing through Ferry counts against your plan like any other data, including any overage or roaming charges. Check your plan's terms before you use Ferry, and stop using it if your carrier tells you to.
- **No guarantee it works or stays unnoticed.** Ferry is not guaranteed to work with every carrier, plan, device or iOS version, and no promise is made that a carrier cannot detect sharing. Detection methods and plan rules change over time.
- **Your devices, your network.** The maintainer is not responsible for any damage to your iPhone or to devices that connect through it, battery wear or overheating, lost data, or anything that happens on or through a connection you share. You are responsible for who you let connect and for all traffic that passes through your iPhone while sharing.
- **Laws and rules.** You are solely responsible for making sure your use of Ferry complies with the laws and regulations that apply to you.
- **No affiliation.** Ferry is an independent open source project. It is not affiliated with, endorsed by or sponsored by Apple, the WireGuard project, or any mobile carrier.

---

## ❓ FAQ

**Is it free?**
Yes | free and open source under the MIT license, with no ads and no in-app purchases.

**Does each device need an app?**
Yes | each device needs a WireGuard client, and WireGuard supports almost everything: iPhone, iPad, Android, Mac, Windows, Linux, and many routers. A device without one can still join the hotspot, but its traffic goes straight out as hotspot traffic and Ferry does not help it.

**Does it need a jailbreak or a VPN entitlement?**
No. Ferry is a regular app that runs its own WireGuard server in its own process. Nothing about it needs a jailbreak, and it never touches the system VPN settings.

**Why does it play silent audio?**
That is how it stays alive in the background. The audio is silent, it mixes with your music, and it stops after your idle timeout (10 minutes by default) with no device sharing.

**Does it work while my iPhone is on Wi-Fi?**
No | Ferry shares the iPhone's cellular connection through Personal Hotspot. It only listens on the hotspot network.

**Does it collect my data?**
No accounts, no analytics, no tracking. See the Privacy section below.

---

## 🔒 Privacy

- Ferry only listens on the hotspot interface, never on other Wi-Fi networks, and WireGuard only lets in devices you have added.
- Pairing keys are generated on the iPhone and stay on the iPhone.
- The app has no accounts, no analytics and no telemetry. The only network traffic it handles is the traffic your own devices ask it to forward.

---

## 🛠️ Built With

- SwiftUI and App Intents | the app, its screens and its Shortcuts actions
- wireguard-go (MIT) and gVisor (Apache 2.0) | the WireGuard server and its TCP/IP stack, built with Go
- XcodeGen | the Xcode project is generated from `project.yml`
- GitHub Actions | this fork's unsigned IPA is built on a hosted macOS runner

## 🙏 Credits

- **Viktor Svirsky** | creator of Tether, the upstream app Ferry is forked from. Upstream: [viktor-svirsky/tether](https://github.com/viktor-svirsky/tether)
- **c12n** | this fork's bundle ID, CI and sideload packaging

## 📄 License

MIT | see [LICENSE](LICENSE). Copyright (c) 2026 Viktor Svirsky.

The WireGuard server is built from wireguard-go (MIT), gVisor (Apache 2.0) and Go's `golang.org/x` packages (BSD). A built Ferry app contains their code, so if you give a build to someone, include their licenses with it.
