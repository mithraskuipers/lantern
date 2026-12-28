# LANtern

*A local Wi-Fi hotspot and captive portal manager.*

![LANtern logo with a lantern and Wi-Fi signals](assets/lantern.png)

LANtern is a guided command-line app for creating and managing Wi-Fi hotspots on Debian-based Linux systems. It requires Python 3.9 or newer and uses NetworkManager for the access point, client addressing, DNS, and internet sharing. It does not depend on Raspberry Pi hardware.

## Features

- 🔌 **Dual Wi-Fi support:** Use one adapter for the internet uplink and another for the hotspot. A shared radio may not support both roles at once. LANtern warns when the adapters share a PHY.
- 📱 **Captive portal:** Show a local portal with an optional heading, message, and links to local web services. HTTP requests are redirected to the portal. Automatic sign-in popups depend on the client device and are not guaranteed on every iOS, Android, or Windows device.
- 🎨 **Custom services:** Add service names, ports, protocols, paths, and descriptions in the setup wizard. Services must already be running and reachable through the laptop firewall.
- 🌐 **Internet sharing:** Share a connected Wi-Fi or Ethernet uplink through the access point, or let NetworkManager use the system's default route.
- 🔒 **Security choices:** Create an open hotspot or protect it with a WPA-PSK passphrase of 8–63 ASCII characters. LANtern does not offer a separate WPA3-SAE option.
- 🚫 **Standalone mode:** Create a local-only hotspot with no internet access for clients.
- 💾 **Temporary or persistent setup:** Temporary hotspots stop when you exit LANtern. Permanent internet-sharing profiles use NetworkManager autoconnect. Permanent local-only hotspots need LANtern installed so their firewall and portal services can start safely after reboot.

## Requirements and installation

LANtern supports Debian-based Linux systems with Python 3.9 or newer. From the project folder, run the bootstrap installer:

```sh
sudo sh install.sh
```

You only need to install LANtern if you want **permanent local-only hotspots** that start after reboot. Temporary hotspots can run directly from the project folder with `sudo python3 lantern.py`. The portal hostname feature works in that mode too. Installing places the command at `/usr/local/bin/lantern` so systemd can launch LANtern's local-only firewall and portal services after boot.

The installer checks for Python 3 and installs it if missing, then LANtern checks for NetworkManager, `iw`, and `nftables` and uses APT to install anything else that is missing. During install, you can choose the default browser hostname for captive portals. It defaults to `lantern.lan`. Enter the full URL `http://lantern.lan/` in a browser to open it manually. Before installing packages, LANtern displays APT's simulated install plan and asks for confirmation. The real APT command then shows its plan and asks again. LANtern disables recommended packages and tells APT to abort if a plan would remove any package. Package installation can still run maintainer scripts and change service state. LANtern does not claim it can undo those package-level effects. The installer does not enable or start NetworkManager automatically. Make sure NetworkManager is managing the network devices and is running, then launch the menu:

```sh
sudo lantern
```

LANtern needs root access to create NetworkManager profiles and write recovery state. The interactive menu guides you through adapter selection, network name, password, and temporary or permanent operation. You can also keep running `sudo python3 lantern.py` from the project folder without installing the command.

If Python 3.9 or newer is already available, you can run `sudo python3 lantern.py install` directly. The install record notes which required packages were missing when setup ran. LANtern leaves those packages installed when you uninstall it, since APT package dependencies, maintainer scripts, and service changes cannot be reliably reversed as a group.

When upgrading an older NetShare install, run this LANtern installer once. It migrates the saved hotspot state and keeps `/usr/local/bin/netshare` as a compatibility link for existing portal services. If NetworkManager is active, it also updates local-only boot protection. If NetworkManager is inactive, the old blocking startup unit is removed so NetworkManager can start. Start NetworkManager and rerun the installer to enable protected local-only startup. If both old and new state files exist or the old install record does not verify its command, the installer stops and leaves those files untouched.

## Commands

```sh
sudo python3 lantern.py                         # interactive menu
sudo python3 lantern.py adapters                # report Wi-Fi AP capability
sudo python3 lantern.py list                    # list LANtern-owned profiles
sudo python3 lantern.py undo                    # select a profile to remove
sudo python3 lantern.py undo PROFILE_NAME       # remove a specific LANtern profile
sudo python3 lantern.py undo PROFILE_UUID       # remove by exact NetworkManager UUID
sudo python3 lantern.py uninstall               # remove LANtern, leave APT packages installed
```

After installation, these can also be run as `sudo lantern list`, `sudo lantern undo`, and `sudo lantern uninstall`.

## Adapter and internet choices

- LANtern reads the Wi-Fi modes advertised by `iw` and marks adapters that report AP mode. This is a driver capability report, not a guarantee that a specific channel or simultaneous AP/client use will work.
- Choose one Wi-Fi adapter to broadcast the hotspot.
- LANtern offers connected Wi-Fi and Ethernet devices as uplinks. It records the active NetworkManager profile's previous IPv4 route metric, sets a preferred metric while sharing, then restores the saved value when the hotspot is removed.
- “No specific uplink” leaves route selection to the system's normal default route.
- **Local only (no internet access)** gives hotspot clients local IP addresses but blocks routed traffic from and to the hotspot adapter. Your laptop's own internet connection continues to work. Clients can reach services on the laptop only when those services listen on the hotspot interface and the laptop firewall allows them. LANtern does not share files or run those services for you.
- Local-only hotspots request Wi-Fi client isolation, so connected clients cannot communicate directly with each other. This may also prevent client-to-client printers or shares. The laptop firewall still controls what clients can reach on the laptop itself.
- Local-only setup can enable a captive portal and collect a heading, message, and links to local web UIs. Links use the hotspot gateway address plus a configured HTTP or HTTPS port and path. The portal does not start, proxy, or expose those web UIs. They must already be running and reachable on the laptop.
- A radio may advertise AP mode but still be unable to run AP and client mode at the same time. LANtern warns when selected adapters share a PHY. Hardware and driver support determine whether that combination can work.
- NetworkManager's shared IPv4 mode provides client addressing and DNS. Internet mode allows routed traffic and local-only mode blocks it. WPA-PSK uses an 8–63 character ASCII passphrase. An open network is available by choice.

LANtern does not replace existing firewall rules. Local-only mode adds its own `inet lantern` nftables rules for forwarding and, when a portal is enabled, redirects HTTP port 80 requests from hotspot clients to the portal. Requests to connectivity-check URLs receive an HTTP redirect to the portal home page using the hotspot gateway IP, so captive assistants do not need to resolve the custom hostname first. HTTPS is not intercepted because redirecting it to an HTTP page causes certificate errors. NetworkManager's shared DNS maps the configured portal hostname (default `lantern.lan`) to the hotspot gateway. Enter the full URL `http://lantern.lan/` in a browser. Typing only the hostname may be treated as a web search. LANtern also prints the direct gateway-IP URL with port `8088` as a fallback if the hostname does not resolve. The portal setup can override this name or enter `none` to disable it. Android checks HTTP and HTTPS connectivity together, and inconsistent results can leave it in a partial-connectivity state instead of opening the sign-in screen. Reliable modern CAPPORT detection requires DHCP option 114 to advertise an API served over HTTPS with a trusted certificate matching its hostname. Without that certificate, LANtern uses legacy HTTP redirects, whose popup behavior depends on the device. Permanent local-only profiles have NetworkManager autoconnect disabled. A separate systemd unit runs after NetworkManager starts, applies the firewall rules, and only then activates those hotspots. If firewall setup fails, NetworkManager still starts normally and the local-only hotspots stay down. The route metric in internet-sharing mode is a preference. Other routes, policy routing, VPNs, and driver behavior can affect which path traffic actually uses.

## Temporary and permanent networks

- **Temporary** disables NetworkManager autoconnect and stays active until you press Enter in LANtern. LANtern removes it on normal exit, Ctrl+C, SIGTERM, or SIGHUP. If the process is killed abruptly or the machine loses power, the next interactive LANtern launch tries to remove leftover temporary profiles and restore their saved uplink settings.
- **Permanent** keeps the hotspot configured until you choose **Undo / stop** or run the `undo` command. Internet-sharing profiles use NetworkManager autoconnect. Local-only profiles wait for LANtern's post-NetworkManager service to install the forwarding block before starting.

For a permanent local-only portal, LANtern also creates a per-hotspot systemd service for the portal page. Undo removes that service, its portal redirect, and its firewall interface entry.

LANtern serializes its own invocations with a lock, so two LANtern processes cannot modify its profiles and route settings at the same time. It cannot prevent unrelated tools or administrators from changing NetworkManager while it is running.

## Ownership and recovery

LANtern records the exact NetworkManager profile UUID it created. Listing and undo operate only on UUIDs present in its state file and verify the profile name before deleting it. A profile that merely starts with `LANtern-` is not treated as owned by LANtern.

The state file is `/var/lib/lantern/profiles.json`. Its directory is set to root-only access and the file is written with mode `0600` using an atomic replacement. It stores profile identity and the prior uplink route metric, not the Wi-Fi password. If this file is invalid, LANtern stops and leaves it untouched rather than silently discarding recovery data.

The installer record is `/var/lib/lantern/install.json`. Uninstall offers to stop and remove LANtern-managed hotspot profiles, restore saved uplink settings, and remove local-only firewall and portal services. It then removes LANtern's command, any verified `netshare` compatibility link, and the install record. It never removes APT packages. Packages LANtern needed remain installed, and package maintainer effects or service state are not reset: APT does not provide a reliable way to restore every dependency and service change to its exact prior state. If you want to remove packages later, review and manage them separately with APT.

If hotspot removal succeeds but restoring the uplink fails, LANtern keeps the recovery record and reports the problem. Run `sudo python3 lantern.py undo PROFILE_NAME` again after fixing the uplink issue to retry restoration. If the saved NetworkManager uplink profile was deleted outside LANtern, LANtern reports that its old metric cannot be restored.

## Troubleshooting

1. Run `sudo python3 lantern.py adapters` and confirm AP mode is reported.
2. Confirm NetworkManager is active: `systemctl status NetworkManager`.
3. Check `nmcli device status` and connect the intended uplink before setup.
4. If two adapters share a PHY, try Ethernet or a second independent Wi-Fi radio.
5. If NetworkManager rejects the selected channel, security mode, AP isolation, or shared mode, try another adapter or driver. Adapter and driver capabilities vary across Debian devices.
6. If LANtern reports that another instance is running, make sure no LANtern menu is still open before retrying.

LANtern does not install hardware drivers or enable NetworkManager. No software can make an adapter support AP mode when its driver or hardware does not provide it.
