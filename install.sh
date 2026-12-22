#!/bin/sh
# Installs spar-agent: the binary, trivy (OS packages only), its config, and a systemd timer that reports
# to spar once a day. Run as root:
#   curl -fsSL https://raw.githubusercontent.com/swiftmade/spar-agent/main/install.sh | sudo SPAR_SERVER=https://spar.example.com SPAR_AGENT_KEY=spar_agent_... sh
# Add SPAR_ALLOW_REBOOT=1 to let the agent reboot this host for pending kernel updates, inside the maintenance
# window set in spar (=0 to forbid it again). Reinstalling without it keeps the current choice.
set -eu

AGENT_VERSION="${SPAR_AGENT_VERSION:-latest}"
# trivy is pinned by version and by hash, in step with spar-action's versions.env. The hashes live here, not
# in trivy's release: a hijacked release ships matching checksums (as trivy 0.69.4 did in March 2026).
TRIVY_VERSION="0.77.0"
TRIVY_SHA_amd64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
TRIVY_SHA_arm64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
PREFIX=/usr/local/lib/spar-agent

[ "$(id -u)" = 0 ] || { echo "Run as root (sudo)." >&2; exit 1; }
[ -n "${SPAR_SERVER:-}" ] && [ -n "${SPAR_AGENT_KEY:-}" ] || { echo "Set SPAR_SERVER and SPAR_AGENT_KEY (spar shows both on the host's page)." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This installer needs systemd. Run spar-agent from cron instead: see the README." >&2; exit 1; }

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64; trivy_arch=64bit; trivy_sha=$TRIVY_SHA_amd64 ;;
  aarch64 | arm64) arch=arm64; trivy_arch=ARM64; trivy_sha=$TRIVY_SHA_arm64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

if [ "$AGENT_VERSION" = latest ]; then
  base="https://github.com/swiftmade/spar-agent/releases/latest/download"
else
  base="https://github.com/swiftmade/spar-agent/releases/download/$AGENT_VERSION"
fi
fetch "$base/spar-agent_linux_$arch" "$tmp/spar-agent"
fetch "$base/checksums.txt" "$tmp/agent-checksums.txt"
(cd "$tmp" && grep " spar-agent_linux_$arch\$" agent-checksums.txt | sed "s/spar-agent_linux_$arch/spar-agent/" | sha256sum -c -)

trivy_tar="trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${trivy_tar}" "$tmp/$trivy_tar"
echo "$trivy_sha  $tmp/$trivy_tar" | sha256sum -c --quiet - || { echo "trivy's checksum does not match the pinned one: not installing." >&2; exit 1; }
tar -xzf "$tmp/$trivy_tar" -C "$tmp" trivy

install -d -m 0755 "$PREFIX" /etc/spar-agent
install -m 0755 "$tmp/spar-agent" /usr/local/bin/spar-agent
install -m 0755 "$tmp/trivy" "$PREFIX/trivy"
case "${SPAR_ALLOW_REBOOT:-}" in
  1 | true | yes) allow_reboot=true ;;
  0 | false | no) allow_reboot=false ;;
  "") allow_reboot=false; grep -q '"allowReboot": *true' /etc/spar-agent/config.json 2>/dev/null && allow_reboot=true ;;
  *) echo "SPAR_ALLOW_REBOOT must be 1 or 0." >&2; exit 1 ;;
esac
umask 077
printf '{"server": "%s", "key": "%s", "trivy": "%s", "allowReboot": %s}\n' "$SPAR_SERVER" "$SPAR_AGENT_KEY" "$PREFIX/trivy" "$allow_reboot" > /etc/spar-agent/config.json
umask 022

cat > /etc/systemd/system/spar-agent.service <<'UNIT'
[Unit]
Description=Report this host's security facts to spar
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/spar-agent
Environment=TRIVY_CACHE_DIR=/var/cache/spar-agent
Nice=10
IOSchedulingClass=idle
UNIT
cat > /etc/systemd/system/spar-agent.timer <<'UNIT'
[Unit]
Description=Run spar-agent daily

[Timer]
OnBootSec=10min
OnUnitActiveSec=1d
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now spar-agent.timer
[ "$allow_reboot" = true ] && echo "Reboots allowed: inside the maintenance window set in spar, only when a kernel update waits. Hold them with: touch /etc/spar-agent/no-reboot"
echo "Sending the first report…"
systemctl start spar-agent.service && echo "Done. spar shows this host's findings now; it reports again daily." || { echo "The first report failed: journalctl -u spar-agent" >&2; exit 1; }
