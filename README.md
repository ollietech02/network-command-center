# NCC // Network Command Center

A home network dashboard that runs on any computer or Raspberry Pi. It shows you at a glance whether the
internet is working, how fast it is, which devices are on your Wi-Fi, how many ads were blocked, and how the computer
itself is doing. It sends phone alerts when something breaks.

- **Internet health:** up/down, latency, packet loss, outage history, a speed test on a schedule
- **Devices:** everything on your network, with names you choose, and a "new device joined" alert
- **Ad blocking** (optional): Pi-hole or AdGuard Home, with live stats, allow/block lists and per-device blocking
- **Phone access** (optional): open it on your phone from anywhere with Tailscale (free), no router changes
- **Alerts:** phone notifications (ntfy) and email (Gmail), a weekly report, and alerts when an important device (a doorbell, a camera) drops off the network
- **Downtime and bedtime:** no internet for chosen devices or groups of devices on a schedule, or paused right now
- **Wi-Fi help:** a channel advisor with steps for your router, and a ready-to-paste report for your internet provider
- **Remote desktop** (optional): control the computer from another one
- **Seven looks:** Sci-fi, Hacker, Clean, Glass, Retro arcade, Cozy lo-fi (with its own lo-fi radio) and Night mission control, plus light/dark and accent colors
- **Light:** about 50-100 MB of memory, plain Python with no extra libraries

## Looks

Pick one when you install, and change it any time in **Tools & settings**. Each also has light/dark and accent colors.
(These pictures use made-up example data.)

| Sci-fi | Hacker | Clean |
|---|---|---|
| [![Sci-fi look](docs/screenshots/look-scifi.png)](docs/screenshots/look-scifi.png) | [![Hacker look](docs/screenshots/look-hacker.png)](docs/screenshots/look-hacker.png) | [![Clean look](docs/screenshots/look-clean.png)](docs/screenshots/look-clean.png) |
| Dark command center with glowing accents | Black and green terminal | Light, simple and friendly |

New in version 2, each with its own shapes and decorations, not only colors:

| Look | What it's like |
|---|---|
| **Glass** | Frosted see-through panels over slowly drifting color, big rounded corners |
| **Retro arcade** | Neon synthwave sun and moving grid, pixel-notched panels, press-down buttons, a "HI-SCORE" of ads blocked |
| **Cozy lo-fi** | Warm paper cards, rain on the window, a desk lamp glow, a steaming mug and a lo-fi radio made right in the browser (nothing is streamed) |
| **Night mission control** | Navy and amber readouts, corner brackets, channel numbers on every panel and a mission clock |

The first time you open the dashboard after an update, a short **What's new** intro plays. Click the version number
next to the title to watch it again.

## Which computers it runs on

| System | Ad blocker | Notes |
|---|---|---|
| **Linux**: Ubuntu, Debian, Linux Mint, Pop!_OS, Zorin, Raspberry Pi OS and other Debian-based versions | Pi-hole or AdGuard Home | The most complete version. Fedora, Arch and openSUSE aren't supported by the installer yet. |
| **Windows 10 (1809 or newer) and 11** | AdGuard Home | Pi-hole needs Linux. CPU temperature isn't shown. |
| **Mac** | | On the way. |

The computer should stay on and connected (a laptop, a desktop or a [Raspberry Pi](#raspberry-pi) all work).

- **On Linux** (including Raspberry Pi): start at [Install on Linux](#install-on-linux) just below.
- **On Windows**: jump to [Windows](#windows) at the bottom of this page.

## Install on Linux

1. Open a terminal and download it:
   ```
   git clone https://github.com/ollietech02/network-command-center.git
   cd network-command-center
   ```
   No git? On this page click the green **Code** button, then **Download ZIP**, and unzip it.
2. Run the installer as your normal user (it asks for your password when it needs it):
   ```
   ./install/install.sh
   ```
3. Pick a pack:

| Pack | What you get | Questions |
|---|---|---|
| **1. Dashboard only** | Just the dashboard | None |
| **2. Home Shield** | Dashboard + Pi-hole ad blocker | None |
| **3. Everything** | Dashboard + Pi-hole + Tailscale (phone access) + remote desktop + restart buttons | Only the Tailscale sign-in |
| **4. Custom** | You choose: look, ad blocker (Pi-hole / AdGuard Home / none), Tailscale, remote desktop, restart buttons | A few |

Before changing anything, the installer shows the full plan and asks **"Go ahead?"**.

If you chose Tailscale, the installer shows a sign-in link. Open it, make a free account (sign in with Google,
Microsoft, Apple or GitHub), click **Connect**, and the installer carries on by itself.

No menu: `./install/install.sh --pack shield` (packs: `dashboard`, `shield`, `everything`). Add `--yes` to accept
every default.

**Remote desktop on Linux:** the installer picks the tool that suits your desktop. Your sign-in details go in
`remote-login.txt` in your home folder (only you can read it), and the dashboard's **Security** tab shows how to
connect. It's reachable from your home network and Tailscale, never the open internet.

| Your computer | What the installer turns on | How you connect |
|---|---|---|
| Ubuntu 24.04 or newer, Debian 13 with GNOME | GNOME's built-in **Remote Login** | An RDP app such as Remmina or Windows "Remote Desktop Connection". You start at the login screen. The Windows App needs Desktop Sharing instead (see [Signing in with remote desktop](#signing-in-with-remote-desktop)). |
| **Raspberry Pi OS** with desktop | Its built-in **VNC** screen sharing | A VNC app such as RealVNC Viewer (free). You see the Pi's screen as it is. |
| Debian 12, Linux Mint, or Xfce, MATE, KDE desktops | **xrdp**, from your system's own packages | Any RDP app. It opens its own desktop session, so sign out at the computer first. |
| No desktop (servers, Raspberry Pi OS **Lite**) | Nothing: there's no screen to show | |

### Signing in with remote desktop

In every case, the **PC name** is the computer's Tailscale name (with Tailscale on) or its address at home. Both are
shown in the dashboard's **Security** tab.

**Linux with GNOME Remote Login** (Ubuntu 24.04 or newer, Debian 13):

1. **Username:** the one in `remote-login.txt` in your home folder (`remote` unless you changed it), typed exactly,
   with nothing in front of it. It is *not* your normal Linux username.
2. **Password:** the one in `remote-login.txt`. To see it, open a terminal on the computer and type
   `cat ~/remote-login.txt`.
3. Accept the certificate warning the first time.
4. You reach the normal login screen. Sign in there with your normal Linux username and password. This step can take
   up to a minute on slower computers. If it gives up, connect again.

**If the app says the credentials are wrong and the username has changed to something strange:** your password was
accepted, but the app failed GNOME's hand-off to the login screen. Retyping the password won't help. Microsoft's
**Windows App** (Mac, iPhone, iPad, Android) is known to do this. Use **Desktop Sharing** instead. It connects
straight to the desktop of whoever is signed in at the computer, with no hand-off:

1. On the computer, open **Settings → System → Remote Desktop → Desktop Sharing**.
2. Turn on **Desktop Sharing** and **Remote Control**, and set a username and password there. These are separate from
   Remote Login.
3. In the app, connect to the address shown on that page. This is usually port **3390**, for example `my-pc:3390`,
   because Remote Login already uses 3389.

   Someone must be signed in at the computer for this to work. If the screen is locked, you unlock it with the normal
   password.

**To change the Remote Login password:**

1. Go to **Settings → System → Remote Desktop → Remote Login**, then **Unlock** and type the new password.
2. Restart Remote Login so it uses the new password for every sign-in: `sudo systemctl restart gnome-remote-desktop`.
   Until you restart it, apps can keep failing with "credentials are wrong".
3. Put the new password in `remote-login.txt` too, so you don't lose it.

**Windows computer** (Windows Pro, Education or Enterprise):

1. **Username:**
   - If you sign in to Windows with a Microsoft account (an email address), use that **full email address**. To check,
     open **Settings → Accounts → Your info**. If it shows an email, it's a Microsoft account.
   - If you sign in with a local account, use its name. To see it, type `whoami` in a terminal on that PC: it's the part
     after the `\`.
2. **Password:** the account's real **password**, not the Windows Hello PIN, fingerprint or face sign-in. Remote
   Desktop never accepts the PIN.
3. If you always sign in with a PIN and it still says the password is wrong:
   - Sign in on the PC itself once with the password: on the sign-in screen, choose **Sign-in options → Password**.
   - Turn off **Settings → Accounts → Sign-in options → "For improved security, only allow Windows Hello sign-in…"**,
     then try again.
4. Accept the certificate warning the first time.

## Raspberry Pi

A Raspberry Pi makes a good always-on home for the dashboard: small, quiet, and cheap to leave running. It uses the
Linux installer above, and everything works on it except where noted below.

> Not tested on a real Raspberry Pi yet: the automatic tests run on regular PCs. If something goes wrong, please
> [report it](#found-a-bug).

**What you need**

- A **Raspberry Pi 4 or 5** (the 2 GB model is plenty), its official power supply, and a good 32 GB microSD card.
- A **network cable** to your router. Wi-Fi works, but a cable is steadier for something the whole home relies on.

**Pick a version of Raspberry Pi OS**

| | Raspberry Pi OS **Lite** | Raspberry Pi OS **with desktop** |
|---|---|---|
| Screen | None needed. It sits in a corner. | Plug in a monitor or TV (micro-HDMI on the Pi 4 and 5) |
| Open the dashboard | From your phone or laptop (see step 5) | On the Pi itself, or from your phone or laptop |
| Remote desktop | Not available (no desktop to show) | The Pi's built-in VNC screen sharing |
| Good for | Lowest memory use | Showing **Display mode** on a TV |

**Set it up**

1. On any computer, install the free [Raspberry Pi Imager](https://www.raspberrypi.com/software/) and put Raspberry
   Pi OS on the card. In its settings, turn on **SSH** and choose a username and password.
2. Put the card in the Pi, plug in the network cable and power, and wait about a minute.
3. From a terminal on your computer (Windows: PowerShell), connect to it, using the username you chose:
   ```
   ssh yourname@raspberrypi.local
   ```
4. Install, the same as on any Linux computer. Pick **3. Everything** if you want to open it from your phone:
   ```
   sudo apt install -y git
   git clone https://github.com/ollietech02/network-command-center.git
   cd network-command-center && ./install/install.sh
   ```
5. Open the dashboard. For safety it only opens on the computer it runs on, so from another device use one of these:
   - **Tailscale** (easiest): with Tailscale on, open the address the installer showed you, on your phone or laptop.
   - **SSH**: run `ssh -L 8088:127.0.0.1:8088 yourname@raspberrypi.local` on your computer, then open
     http://localhost:8088 there.

**Good to know**

- **Only one ad blocker per home.** If another computer already runs Pi-hole or hands out addresses (DHCP), turn
  that off before the Pi takes over, so the two don't fight.
- **Speed tests on older Pis** (Pi 3 and earlier) top out around 100-300 Mbps because of their network port, even if
  your internet is faster.
- **CPU temperature** shows on the dashboard like on any Linux computer.

## Everyday commands (Linux)

```
./ncc status      is it running?
./ncc restart     restart the dashboard
./ncc logs        recent log lines
./ncc backup      back up settings and history (keep the file private: it holds passwords)
./ncc test        quick self-test
```

## Uninstall (Linux)

```
./install/uninstall.sh
```

It removes the dashboard and asks separately about Pi-hole, AdGuard Home, Tailscale, remote desktop, and your history.

## After installing

- Open **http://localhost:8088**, or **Network Command Center** in your apps menu.
- **Make the ad blocker cover your whole home:** open the dashboard's **Pi-hole** (or **AdGuard Home**) tab.
  The **Whole-home setup** guide shows the steps for your router, with your own addresses filled in, and counts how
  many devices are using the ad blocker so you can tell when it's working. The short version is below.
- **Phone alerts and email:** set them up in the dashboard's **Security** tab.
- **Change the look:** **Tools & settings → Appearance → Style**. Each browser can pick its own, and Display mode on that browser uses the same style (any of the seven), theme and accent.
- **Default look for everyone:** on the computer itself or a Tailscale device, **Tools & settings → Appearance → Default for everyone** sets the style, theme (dark, light or match the device) and accent color that the dashboard and Display mode start with. Anyone can still pick their own; **Use the default look** goes back to it.
- **Watch one device's lookups:** on the **Devices** tab press **lookups** next to a device, or pick it in the menu at the top of
  **Live DNS queries** on the ad blocker tab. The feed then shows only that device, live. Lookups show the names you gave your devices.
- **Live device list:** the **Devices** tab updates by itself every few seconds (the computer rescans your network every
  minute). The **Connected by** column shows how each device is connected: Wi-Fi and which band, a cable and which port,
  or the router's own internet side.
- **Home Assistant alerts:** put its address in `config/ncc.env` (`HA_URL=http://<its address>:8123`) and restart the
  dashboard. If Home Assistant stops answering for about a minute you get a phone alert saying whether its box is off the
  network or only the app stopped, and another when it's back on. A quick restart that's too short for a "down"
  alert still gets a "back on" alert. It only checks; it never changes anything in Home Assistant.
- **Important device alerts:** press **✎** next to a device and tick **🔔 Alert me if this device is off the network**.
  Pick how long (2 minutes to 1 hour). Your phone gets an alert when it's been gone that long, and another when it's back.
- **Downtime groups and bedtime:** on the **Devices** tab, **Downtime groups** gives a group of devices (say, the kids'
  tablets) no internet on a schedule, like school nights 21:30 to 07:00, or right now for 30 minutes to 2 hours. A single
  device can have its own bedtime in its **✎** editor. Both need Pi-hole with `PIHOLE_BLOCK=1`, and they only lift blocks they made themselves.
- **Report for your internet provider:** **Internet → Outage report → Report for your internet provider** works for any
  company (AT&T, Xfinity, Spectrum, Verizon, T-Mobile, Cox, Optimum, Frontier, CenturyLink, Starlink or another). It guesses yours, lets you pick, links their support page and builds a
  short text with outages on the provider's side, speed tests and delays, ready to paste into a support chat or email to
  yourself. It lists no account details or device names.
- **Wi-Fi channel advisor:** **Internet → Wi-Fi neighbors** suggests the quietest channel for each of your radios, with
  step-by-step instructions for AT&T, Xfinity, Spectrum, Verizon, TP-Link, Netgear, ASUS and mesh systems.
- **Alexa announcements** (with Home Assistant): **Tools → Alexa announcements** speaks chosen alerts on your Echo
  speakers, with quiet hours. It calls a Home Assistant script (`HA_ANNOUNCE_SCRIPT`, default `script.alexa_announcement`)
  with `message` and `chime` fields, and needs an access token in `~/.config/ncc/ha-token`. Off until you switch it on.
- **Live DNS queries** fold repeats into one line with a count (×144), so one chatty device can't push everyone else off the list.
- **Delete a device from the inventory:** press **✎** next to it, then **🗑 Delete**. Its name, type and company are forgotten.
  A device that's still on your network shows up again on the next scan as a new, unnamed device.
- **Using the computer yourself for a while?** Press **⏸ Pause** at the top of the dashboard (on the computer itself).
  Public web access and automatic speed tests switch off for 30 minutes to 4 hours, a time you type in (**Custom…**),
  or until you press **Resume**, then come back by themselves. Monitoring, the ad blocker and alerts keep running.
- **Pick your own times:** every time menu (speed tests, website checks, how long a sign-in lasts, history, Pause and
  more) has a **Custom…** choice. Type a number or something like `90 min`, `1.5 h` or `3 days`.
- **New versions:** once a day the dashboard checks GitHub for a newer release. When there is one, a banner appears at the
  top of the dashboard and your phone gets an alert. Press **Update…** in the banner, then **⬆ Update now**: it makes a
  backup, installs the new version and restarts in about a minute. Your settings, history and accounts are kept, and if
  the new version doesn't pass its check, the old one is put back. The button works on the computer itself and on your
  Tailscale devices. Only the public release list is read; nothing about your computer is sent.
- **Something wrong?** See [Found a bug?](#found-a-bug) below.

## Whole-home ad blocking

Until devices are pointed at the ad blocker, it only protects the computer it's installed on. The installer never
changes your router, so you do this part yourself (about 5 minutes):

**Most routers** (Google/Nest Wifi, eero, TP-Link, ASUS, Netgear, Linksys and others):
1. Give this computer an address that never changes: a "DHCP reservation" in the router, or a manual address in
   Settings → Wi-Fi → ⚙ → IPv4.
2. In the router's settings, find **DNS** (usually under LAN, DHCP or Advanced) and set **DNS 1** to this computer's
   address. For **DNS 2**, put your router's own address (or `1.1.1.1`) as a backup: then if this computer is off or
   restarting, the internet keeps working, just without ad blocking. (Now and then a device may ask the backup even
   while this computer is on, so the odd ad can slip through. For the strictest blocking, leave DNS 2 empty, but then
   websites stop loading whenever this computer is off.)
3. Turn Wi-Fi off and on on each device.

**AT&T gateways (BGW210, BGW320) and others that hide the DNS setting:** the ad blocker hands out the addresses instead.
1. Give this computer a manual address outside AT&T's range, e.g. `192.168.1.2` (Settings → Wi-Fi → ⚙ → IPv4 → Manual:
   netmask `255.255.255.0`, gateway `192.168.1.254`, DNS `1.1.1.1`). Then run `./ncc restart`.
2. In Pi-hole (`http://localhost:8081/admin` → Settings → DHCP) turn on the DHCP server: range `192.168.1.64` to
   `192.168.1.253`, router `192.168.1.254`, lease time `7d`. In AdGuard Home it's Settings → DHCP settings.
3. **Right after**, on the gateway (`http://192.168.1.254` → Home Network → Subnets & DHCP) set **DHCPv4 Server** to
   **Off**. It asks for the Device Access Code on the gateway's sticker.
4. **Recommended: add a backup DNS**, so the internet keeps working while this computer is off or restarting (ads just
   aren't blocked until it's back). Pi-hole, in a terminal (if you already added your own lines to this setting, add
   this one to them instead):

   ```
   sudo pihole-FTL --config misc.dnsmasq_lines '["dhcp-option=option:dns-server,192.168.1.2,192.168.1.254"]'
   ```

   Use this computer's address and your gateway's. AdGuard Home: in `/opt/AdGuardHome/AdGuardHome.yaml`, under
   `dhcp:` → `dhcpv4:` → `options:`, add `- 6 ips 192.168.1.2,192.168.1.254`, then run
   `sudo systemctl restart AdGuardHome`. The dashboard's Whole-home setup guide shows these with your own addresses.
5. Turn Wi-Fi off and on on each device.

While the computer is off, new devices can't join (devices already connected keep working through the backup DNS, if
you added one), and after 7 days the rest lose their connection, so keep it plugged in. **To undo:** turn the gateway's DHCPv4 Server back on, then turn off the ad blocker's DHCP. If a few devices still
show ads, they may be using AT&T's DNS over IPv6: Home Network → IPv6 → Off.

**One device only:** set that device's DNS to this computer's address (iPhone: Settings → Wi-Fi → ⓘ → Configure DNS →
Manual; Windows: Settings → Network → your network → DNS server assignment → Edit).

## Safe by default

- The dashboard only listens on the computer itself (`localhost`), so other devices can't open it directly. Phones reach it through Tailscale's private
  network, never through an open port.
- Nothing is opened to the internet. "Web access" (any browser, no Tailscale) is a separate switch you turn on
  yourself, and it uses passwords plus emailed sign-in codes. **Forgot password?** on the sign-in page emails a reset
  code to the address on that account. Every reset sends your phone an alert, and the page never says whether a
  username exists.
- It never signs in to your router or changes its settings unless you save an AT&T gateway's access code (see
  [AT&T gateways](#att-gateways)); even then it only changes something when you press a button and confirm. On Windows it adds Windows Firewall
  rules only for what you picked (ad blocker, Remote Desktop), limited to your home network and Tailscale.
- Passwords live in `~/.config/ncc/secrets.env` (Windows: `C:\Users\<you>\.config\ncc\secrets.env`), readable only by you, and
  never in this folder.
- Pi-hole, AdGuard Home and Tailscale are downloaded only from their official sources. AdGuard Home is checked against
  its published checksum; on Windows, Tailscale's installer must carry Tailscale's digital signature. If the ad blocker breaks name lookups, the installer undoes its DNS change.

## AT&T gateways

On AT&T gateways (BGW210 / BGW320), the installer notices and turns on extra router stats read from the gateway's own
status pages: whole-home internet speed, data usage, and the device list. Other routers get everything else.

**Optional: let the dashboard sign in to the gateway.** Add the Device Access Code printed on the gateway's sticker to
`~/.config/ncc/secrets.env` as `GATEWAY_ACCESS_CODE=...`, set `SYSTEM_CONTROLS=1` in `config/ncc.env`, and restart.
Then you also get:
- **⚡ Test at the gateway:** the gateway's own speed test, which measures the line with no Wi-Fi or computer in the way.
- **Who's using the internet now:** open connections per device, from the gateway's connection table.
- **Line health** (errors, drops, link speed) and the gateway's speed tests in the report for your provider.
- **Apply on gateway** buttons in the Wi-Fi channel advisor (only for the gateway's own radios, with Undo), and
  **Restart 2.4 GHz / 5 GHz Wi-Fi** and **Restart router** buttons in **Tools → Restart**. Each asks you to confirm.

The code is only sent to the gateway itself. If the gateway refuses it, the dashboard waits 30 minutes before trying
again so the gateway doesn't lock you out.

## Settings file

`config/ncc.env` holds the settings; `config/ncc.env.example` explains each one. After changing it, run `./ncc restart`.

## Connect your AI

Bring whichever AI assistant you already use. It always runs with **your own** account: nobody shares one, and this
project never needs one. There are three ways to link an AI, from easiest to most powerful.

### 1. Any AI chat app (ChatGPT, Claude, Gemini, Copilot...): nothing to install

1. In the dashboard, open **Troubleshoot** and press **Copy for my AI**. It copies a health report with passwords
   and private details removed, plus instructions for the AI.
2. Paste it into your AI chat (on your computer or phone) and describe the problem.

### 2. An AI that can work on your computer: it can check and fix things with you

These tools run in a terminal and can look around the dashboard folder. Each one reads this project's guide for AIs
([`AGENTS.md`](AGENTS.md)) by itself: how everything works, which commands to use, and the safety rules (look first,
ask before changing anything, never show passwords).

| AI | Install | Sign in | Reads the guide from |
|---|---|---|---|
| **Claude Code** (Anthropic) | Linux/Mac: `curl -fsSL https://claude.ai/install.sh \| bash`<br>Windows (PowerShell): `irm https://claude.ai/install.ps1 \| iex` | Run `claude` and follow the link | `CLAUDE.md` |
| **Codex** (OpenAI) | Linux, Mac and Windows: `npm install -g @openai/codex` | Run `codex` and sign in with ChatGPT | `AGENTS.md` |
| **Gemini CLI** (Google) | Linux, Mac and Windows: `npm install -g @google/gemini-cli` | Run `gemini` and sign in with Google | `GEMINI.md` |
| **GitHub Copilot** | Install [VS Code](https://code.visualstudio.com), then its Copilot extension | Your GitHub account | `.github/copilot-instructions.md` |
| **Cursor** | Download from [cursor.com](https://cursor.com) | Your Cursor account | `AGENTS.md` |

- **Same on Linux and Windows,** except Claude Code's install command. On Windows, type the commands in
  **PowerShell**. Copilot (through VS Code) and Cursor are apps: their websites give you the right download.
- The `npm` commands need [Node.js](https://nodejs.org) (version 20 or newer) first. On Windows, use the installer
  from nodejs.org.
- **Codex on Windows** is newer than on Linux and Mac. If it misbehaves, check OpenAI's Codex page.
- Some of these need a paid plan with that company. Check its own site before you sign up: this project never
  charges anything.

**Start the AI in the dashboard folder.** That's how it finds the guide by itself: there's no need to tell it to read
anything. Started anywhere else, it won't see the guide. With VS Code or Cursor, open the dashboard folder
(**File → Open Folder**).

```
cd network-command-center                      (Windows: cd Documents\network-command-center)
claude                                         (or: codex, gemini)
```

Then say what's wrong, for example:

> *"The dashboard says DNS is failing. Help me fix it."*

**AI chat apps** (ChatGPT, Claude or Gemini on the web or a phone) can't see files on your computer, so they can't read
the guide. Use **Copy for my AI** instead (way 1 above): the instructions are built into the text you paste.

The health report on its own: `./ncc doctor` (Windows: `ncc doctor`).

### 3. The "Ask" box inside the dashboard

The **Ask** box in the **Troubleshoot** tab can answer questions with Claude Code, Codex or Gemini CLI.

1. Install one of them and sign in once (see the table above).
2. On the computer running the dashboard, open **Tools & settings → AI assistant** and pick it. It says
   "(not installed)" if the dashboard can't find it.
3. In **Troubleshoot**, type a question in plain words and press the button, which now says **Ask Claude Code**
   (or Codex, or Gemini CLI). With no AI picked it says **Ask (rules)** and answers from built-in checks.

It runs that program on this computer with your own sign-in. It only sends a snapshot of the measurements, with
private details removed, and gives it no access to your files or commands. It answers questions asked on this
computer, on your own Tailscale devices signed in with your PIN, and from full (not view-only) web logins, so you can
ask from your phone too. Signed-out visitors and view-only accounts can't use your AI account, and other devices are
limited to 30 questions an hour.

## Windows

The parts above that are for everyone (After installing, ad blocking, Safe by default, Connect your AI) apply on Windows
too. These are the Windows-only steps.

### Install on Windows

1. On this page click the green **Code** button, then **Download ZIP**.
2. Right-click the ZIP → **Properties** → tick **Unblock** (if you see it) → **OK**. Then right-click → **Extract All**,
   and put the folder somewhere it can stay, like `Documents\network-command-center`.
3. Open the folder and double-click **`install-windows.cmd`**. If Windows shows "Windows protected your PC", click
   **More info → Run anyway**.
4. Pick a pack (the same choices as on Linux, with AdGuard Home as the ad blocker). The installer shows the full plan and
   asks **"Go ahead?"** before it changes anything. If a step needs administrator rights (the ad blocker, Tailscale or
   Remote Desktop), Windows asks **once**: click **Yes**.

If you don't have Python, the installer adds it for you (Python 3.12 from python.org, through Windows' own `winget`).
The dashboard starts by itself whenever you sign in to Windows, and **Network Command Center** appears in the Start
menu. Everyday commands: open the folder in a terminal and type `.\ncc status`, `.\ncc restart`, `.\ncc logs` or
`.\ncc backup`. To remove it, double-click **`uninstall-windows.cmd`**.

### Good to know on Windows

- **AT&T gateways:** AdGuard Home can't hand out addresses on Windows, so set the DNS on each device instead (the
  dashboard shows how). For the whole home at once on AT&T, use a Raspberry Pi or Linux computer with Pi-hole.
- **Remote Desktop** only works on Windows Pro, Education and Enterprise. Sign in with your account's password (not the
  PIN). For a Microsoft account, the username is its full email address. See
  [Signing in with remote desktop](#signing-in-with-remote-desktop).
- **Wi-Fi neighbors** on Windows 11 need Location turned on (Settings → Privacy & security → Location).
- The dashboard runs while you're signed in. The ad blocker runs all the time.

## Found a bug?

Please tell us! Open the **[Issues](https://github.com/ollietech02/network-command-center/issues)** page and click
**New issue → Report a problem** (a free GitHub account is needed). The dashboard has a shortcut too:
**Troubleshoot → Found a bug? → Report a problem**, which fills in your version for you. Ideas are welcome there as well
(**Suggest an idea**).

Reports are public, so leave out passwords, email addresses and other private details. Have a look at the open issues
first: someone may have reported it already.

## Credits

Pi-hole, AdGuard Home and Tailscale are separate projects owned by their makers. This dashboard just installs and
talks to them. Licensed under the MIT License (see `LICENSE`).
