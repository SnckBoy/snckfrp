# SnckFRP management panel

SnckFRP packages the FRP client/server binaries with a small, self-hosted management panel. The panel runs on TCP **8080** by default; the FRP control listener runs on TCP **8670** by default for new installations.

## One-command installation (Ubuntu / Debian)

```bash
curl -fsSL https://raw.githubusercontent.com/SnckBoy/snckfrp/main/install.sh | sudo bash
```

The installer shows a maintenance menu (install/update, status, logs, restart, uninstall while preserving data, full removal, or rotate the shared FRP authentication token). It builds `frpc`, `frps`, and `snckfrp-panel`, asks for the public VPS address and initial administrator credentials, creates a shared FRP authentication token, installs two systemd services, and starts them. New installations use FRP control TCP port **8670** by default; set `SNCKFRP_FRP_PORT` to override it. Updates preserve the existing server configuration. Set `SNCKFRP_ADMIN_USER`, `SNCKFRP_ADMIN_PASSWORD`, and `SNCKFRP_SERVER_ADDR` before running for non-interactive setup. Administrator passwords must be at least 12 characters.

Open `http://YOUR_VPS_IP:8080` and sign in with the administrator account created during installation. The panel supports multiple named client profiles and TCP, UDP, HTTP, and HTTPS tunnel definitions; independent per-profile FRP tokens and server processes; automatic TOML preview, copy and download; private bootstrap links; online/offline client status; profile/tunnel editing and deletion; and a configurable public server address. During first-time setup, you can optionally create a Windows TCP profile that maps `127.0.0.1:2080` to public TCP port `2080`.

## Services and files

- `snckfrp-panel.service` — authenticated management UI on `0.0.0.0:8080`.
- `snckfrp-panel.service` — authenticated management UI and supervisor for profile-specific FRP server processes.
- `/var/lib/snckfrp/panel.json` — panel listener, public server address, base control port and state path.
- `/var/lib/snckfrp/state.json` — administrator password hash, per-profile tokens, assigned ports and client profiles.
- `/var/lib/snckfrp/profile-servers/<profile-id>.toml` — private FRPS configuration generated for each profile.
- Each profile's FRPS dashboard binds to loopback only; the panel uses its authenticated `/api/clients` endpoint to determine whether that profile has an online client.

Useful commands:

```bash
systemctl status snckfrp-panel snckfrp-frps
journalctl -u snckfrp-panel -f
journalctl -u snckfrp-frps -f
```

Open the panel port and the per-profile FRP control port(s) shown in the panel in both the VPS firewall and cloud security group. Each profile receives its own control port and HTTP/HTTPS vhost ports. Also allow the public remote ports assigned to TCP/UDP tunnels. HTTP/HTTPS tunnels require the assigned vhost listener ports and matching DNS records. The panel does not modify cloud firewall rules.

## Authentication model and client setup

SnckFRP runs one isolated `frps` process per client profile. Each profile receives an independent random FRP authentication token, a unique control port, private dashboard credentials, and its own generated server configuration. The bootstrap key is a separate random bearer secret that protects access to that profile's generated client configuration.

Install the `frpc` binary on the client device, then use the profile's **Copy Linux setup** action to fetch `frpc.toml` and start the client. After changing a tunnel, download the updated configuration and restart `frpc` on that client. The panel restarts only that profile's FRP server when its tunnel definitions change. The maintenance menu's **Rotate FRP server authentication token** option rotates every profile's independent token and restarts the panel-managed FRP processes. All clients must download their updated configuration and reconnect. The **Copy Windows setup** action creates a PowerShell command that downloads the official FRP v0.72.0 Windows AMD64 release, fetches that profile's TOML configuration over its private bootstrap URL, and starts `frpc` in the current PowerShell window. This is a client-side setup action; the panel does not silently control remote PCs.

## Security notes

The panel uses administrator authentication, HttpOnly/SameSite session cookies, CSRF checks for state-changing API requests, rate-limited login attempts, hashed administrator passwords, and private file permissions. The bootstrap URL is a bearer secret: keep it private and rotate/delete the profile if it is exposed. Do not expose the panel over plain HTTP on an untrusted network; put it behind HTTPS with a trusted reverse proxy. The installer does not modify cloud firewall rules.

---

