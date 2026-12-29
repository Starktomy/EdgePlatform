# Signed systemd updates

Updates are opt-in on standard `/opt/edge-api` or `/opt/edge-node` installations.
Do the first installation with a separately verified package. The running
release must already contain `auto-update.sh` and its companion `upgrade.sh`.
Keep the release signing key offline, separate from the machine CA.

## Publish a build

Use OpenSSL 3, a unique increasing integer for every release attempt and
a short expiry. Publish the three files in the channel directory over HTTPS.
Replace the metadata last. Use separate channels for maintenance groups so
every replica does not start the update at the same time.

~~~bash
set -eu
component=node
arch=amd64
channel=canary
serial=2026122901
archive="dist/edge-$component-linux-$arch.tar.gz"
digest=$(sha256sum < "$archive" | cut -d' ' -f1)
expires=$(($(date +%s) + 86400))
mkdir -p "$channel"
manifest="$channel/edge-$component-linux-$arch.release"
cp "$archive" "$channel/$digest.tar.gz"
printf 'edge-v1 %s %s %s %s %s %s\n' "$component" "$arch" "$channel" "$serial" "$expires" "$digest" > "$manifest"
openssl pkeyutl -sign -inkey /secure/release-ed25519.pem -rawin -in "$manifest" -out "$manifest.sig"
~~~

## Configure a host

Install the corresponding Ed25519 PEM public key as `/etc/edge-node/update.pub`
through the trusted host provisioning channel. Create a root-owned
`/etc/edge-node/update.env` with the origin, channel and lowest serial the host
may install. Keep both files and the containing directory writable only by root.

~~~ini
EDGE_UPDATE_URL=https://releases.example.net/edge
EDGE_UPDATE_CHANNEL=canary
EDGE_UPDATE_MIN_SERIAL=2026122901
~~~

For API hosts use `/etc/edge-api/` and add
`EDGE_READY_URL=https://portal.example.net/readyz` pointing directly to this
replica. Enable the timer for the appropriate component.

~~~bash
component=node
install -m 0644 /opt/edge-$component/current/edge-update@.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now edge-update@$component.timer
~~~

The timer checks every 15 minutes with up to five minutes of jitter. Redirects
are refused. Before restarting a service the updater records the attempted
serial under the release lock. Failed startup restores the prior release and
units. To retry, sign a higher serial. Advance the local floor for a newer
manual installation and preserve `.update-serial` when restoring a host.
Coordinate database migrations, key rotation and traffic draining separately.
Disable the timer before an incompatible release. Upgrade each custom
instance template explicitly.
