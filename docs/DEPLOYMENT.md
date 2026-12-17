# Deployment guide

This guide deploys the panel from a clean repository copy. It deliberately does not copy private runtime state from another machine. Use the migration section only when you explicitly want to transfer your selected hosts and DNS profiles.

## Architecture

```text
Browser
  -> Windows backend 127.0.0.1:8788
  or
  -> Linux authenticated gateway :8765 -> backend 127.0.0.1:8788

Panel
  -> official zapret2 engine (winws2 or nfqws2)
  -> local SmartDNS
  -> selected DNS routes and measurement probes
```

On Linux, engine probes and SmartDNS run inside the `zapretns` network namespace. A private veth link (`10.250.250.1/30` ↔ `10.250.250.2/30`) isolates that traffic. Only the authenticated web gateway is published on the host by default.

## Requirements

### Windows

- Windows 10 64-bit or newer;
- Python 3.10 or newer in `PATH`;
- Administrator rights (WinDivert requires elevation);
- for built-in SmartDNS: WSL2 with Ubuntu 24.04 and systemd support;
- outbound HTTPS to GitHub and the services you select;
- optional Node.js for JavaScript syntax checks during upgrades.

### Linux

- Ubuntu 22.04/24.04 on x86_64;
- root access;
- outbound HTTPS to GitHub, iplist, DNS providers, and measured services;
- kernel NFQUEUE support (standard Ubuntu kernels include it).

The Linux installer installs these packages: `python3`, `python3-dnspython`, `git`, `curl`, `iproute2`, `iptables`, `dnsmasq`, `stubby`, `dante-server`, and `musl`.

## Windows installation

1. Clone or copy this repository to a temporary directory.
2. Open PowerShell as Administrator.
3. Run:

   ```powershell
   cd path\to\zapret2-control-center
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\windows\install.ps1
   ```

The installer:

1. creates `C:\zapret2`;
2. copies the panel;
3. if needed, downloads the latest official `bol-van/zapret2` Windows release and verifies GitHub SHA-256;
4. checks Python and optional JavaScript syntax;
5. registers `Zapret2PanelAutostart` for the current user at logon with elevated rights;
6. starts the panel and opens <http://127.0.0.1:8788>.

Existing `C:\zapret2\panel\data` is not deleted. A repository copy contains no runtime data, so normal code installation cannot overwrite your host lists or DNS configuration.

### Optional Windows SmartDNS runtime

The DPI panel itself does not require WSL. Built-in SmartDNS on Windows uses WSL2 Ubuntu 24.04. Prepare it once:

```powershell
wsl --install -d Ubuntu-24.04
```

Then inside Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y smartdns
```

Modern WSL releases support systemd. If `systemctl` is unavailable inside Ubuntu, enable systemd in `/etc/wsl.conf` and restart WSL. The panel writes its generated SmartDNS configuration and starts its own WSL service; do not reuse another SmartDNS instance on the same port.

### Windows verification

```powershell
.\windows\verify.ps1
Get-ScheduledTask -TaskName Zapret2PanelAutostart | Select-Object TaskName,State
Invoke-RestMethod http://127.0.0.1:8788/api/update/check
```

Expected:

- zapret2 reports running;
- the task exists and is Running or Ready;
- installed and latest official versions are shown;
- browser pages load without console errors.

## Linux installation

1. Copy this repository to the target machine, for example `/usr/local/src/zapret2-control-center`.
2. Detect values if needed:

   ```bash
   ip -4 route show default
   ip -4 -o addr show scope global
   ```

3. Install:

   ```bash
   cd /usr/local/src/zapret2-control-center
   sudo bash linux/install.sh
   ```

   Non-default network values:

   ```bash
   sudo bash linux/install.sh --wan enp1s0 --host 192.0.2.10
   ```

The clean installer refuses to overwrite an existing `/opt/zapret2`. It clones the official zapret2 source, overlays this panel, downloads a pinned official SmartDNS release with SHA-256 verification, stages the official Linux engine release, validates `nfqws2 --dry-run`, installs systemd units, and starts the stack.

### Generated Linux credentials

The authenticated gateway creates random credentials on first start:

```bash
sudo install -m 0700 -o root -g root /dev/null /tmp/zapret-access
sudo cat /opt/zapret2/panel-linux/data/linux-access.json | sudo tee /tmp/zapret-access >/dev/null
sudo chmod 0600 /tmp/zapret-access
sudo cat /tmp/zapret-access
sudo rm -f /tmp/zapret-access
```

Use the displayed username and password at `http://SERVER_IP:8765/`. Replace `SERVER_IP` with the address printed by the installer.

### Linux verification

```bash
systemctl --no-pager --failed
systemctl is-active zapret-netns zapret-bootstrap-dns zapret-panel-smartdns dnsmasq-zapret zapret2-nfqws-ns danted-zapret zapret-panel-backend zapret-panel
ip netns exec zapretns curl -sS http://127.0.0.1:8788/api/update/check
curl -I http://127.0.0.1:8765/
```

The direct gateway request without credentials must return `401`. The panel URL with credentials must return `200`. For POST requests the gateway requires same-origin JSON.

## Connecting Windows to Linux SmartDNS

The Linux panel gateway is not itself a DNS server. Use the DNS page in the panel to add and select resolvers and routes. If you want another computer to use a separately exposed DNS port, add an authenticated tunnel or a firewall rule intentionally; the clean installer does not expose DNS publicly.

For local Windows SmartDNS during Windows installation, the panel runs its own runtime and displays the current endpoint on the DNS page. Point the Windows network adapter DNS to that endpoint only after checking the page, because WSL/loopback addresses can change after reboot. Keep the previous DNS addresses so you can restore them.

For automatic IP-blocked host routing, the panel does not need to replace the adapter DNS. It creates and reconciles tagged Windows NRPT rules only for those confirmed hosts, pointing them to the current WSL SmartDNS endpoint. Global DNS and third-party DNS agents remain unchanged; stopping SmartDNS or disabling the setting removes the panel-owned rules.

Some local DNS agents can intercept even NRPT traffic on port 53. The panel's own availability probes therefore query the SmartDNS control endpoint directly for its automatically routed domains. This keeps panel measurements independent of third-party DNS software without changing that software's configuration.

## Migration from another installation

1. On the old panel, open **Settings → Backup → Export JSON**.
2. Transfer the export over a protected channel. It can contain private DNS profile URLs and your host history.
3. On the new panel, use **Settings → Import JSON**.
4. Review services, host ownership, wildcard conflicts, and DNS routes before applying.
5. Run a quick check, then manually run the full subdomain check only for wildcard groups that matter.

Never put an export in git or a public issue.

## Post-install checklist

1. Open all seven pages and check for missing controls or console errors.
2. Verify the engine version in Settings.
3. Add your DNS providers on the DNS page. Mark a resolver as Smart DNS only if it actually returns addresses of its own proxy network.
4. Install services from Catalog or add custom hosts.
5. Run **Services → Test**. Start with quick checks; use full subdomain checks manually.
6. Review diagnostics:
   - DPI/SNI failures should improve with zapret2;
   - TCP/IP failures need Smart DNS or VPN;
   - DNS failures need resolver changes;
   - `nonblock` means the endpoint itself did not provide a normal service response.
7. Enable or disable startup automation in Settings.
8. Create an external backup of `panel/data` or `panel-linux/data` after the first stable configuration.

## Upgrade

### Windows

```powershell
.\windows\install.ps1 -Upgrade
```

The engine can also be updated from **Settings → Check updates**. The updater verifies checksums and creates a rollback backup.

### Linux

```bash
cd /usr/local/src/zapret2-control-center
sudo bash linux/install.sh --upgrade
```

The upgrade creates a tar backup under `/root/zapret2-panel-backups`, preserves `data/`, replaces code and unit files, reruns tests, and restarts services.

## Rollback

- Windows engine backups: `C:\zapret2\update-backups\`.
- Linux panel backups: `/root/zapret2-panel-backups\`.
- Linux updater backups include the exact previous engine files.

Stop the corresponding service, restore files from the backup, and start it again. For panel code, reinstall the previous commit or restore the panel backup. Runtime data is independent of the engine binary.
