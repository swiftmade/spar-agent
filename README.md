# spar-agent

Reports a Linux server's security-relevant facts to [spar](https://github.com/swiftmade/spar) once a day:

- **What listens**, read from `/proc/net` and mapped to processes and containers. Nothing is scanned: the
  agent sends no packets to anything but spar.
- **Runtimes** serving apps (PHP, Node.js, Python, Ruby, Java, nginx, Apache, databases): version, path, users.
- **sshd's effective settings** (`sshd -T`), the **firewall** (ufw, firewalld, nftables, iptables),
  **Docker** containers (privileged, Docker socket mounted, published ports), **pending updates** and reboots.
- **Vulnerable OS packages**, from trivy reading the package database only (`--pkg-types os`). It does not
  scan the disk for libraries or secrets: on a server those are mostly noise.
- **Sites** nginx and Apache serve, so spar can suggest which domains run here.

spar decides what is a problem, so rules improve without upgrading the agent.

## Install

spar shows the command, with this host's key, when you add a host:

```sh
curl -fsSL https://raw.githubusercontent.com/swiftmade/spar-agent/main/install.sh | sudo SPAR_SERVER=https://spar.example.com SPAR_AGENT_KEY=spar_agent_... sh
```

It installs `/usr/local/bin/spar-agent`, trivy (checksum-verified) in `/usr/local/lib/spar-agent`, the
config in `/etc/spar-agent/config.json` (readable by root only), and a systemd timer.

### Reboots in a maintenance window (opt-in)

Unattended security updates install kernel fixes, but they only apply after a reboot. Set a maintenance
window on the server's page in spar, and install with `SPAR_ALLOW_REBOOT=1`: both are needed. In the window,
the agent reboots only if a reboot is actually pending, the server has been up an hour, it has not rebooted
in this window already, and `/etc/spar-agent/no-reboot` does not exist (touch it to hold reboots during an
incident). Servers sharing a window spread over its first half. After the reboot spar shows whether the new
kernel came up.

Without systemd, run `spar-agent` daily from root's crontab. `spar-agent --dry-run` prints the report
instead of sending it.

The agent needs root: other users' processes, `sshd -T` and the Docker socket are not readable otherwise.
