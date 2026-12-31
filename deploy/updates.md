# Signed updates for systemd and OpenRC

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
target=linux
scope=$component
if [ "$component" = node ] && [ "$target" = alpine ]; then scope=node-alpine; fi
arch=amd64
channel=canary
serial=2026122901
archive="dist/edge-$component-$target-$arch.tar.gz"
digest=$(sha256sum < "$archive" | cut -d' ' -f1)
expires=$(($(date +%s) + 86400))
mkdir -p "$channel"
manifest="$channel/edge-$component-$target-$arch.release"
cp "$archive" "$channel/$digest.tar.gz"
printf 'edge-v1 %s %s %s %s %s %s\n' "$scope" "$arch" "$channel" "$serial" "$expires" "$digest" > "$manifest"
openssl pkeyutl -sign -inkey /secure/release-ed25519.pem -rawin -in "$manifest" -out "$manifest.sig"
~~~

Use `target=alpine` for Alpine node builds. The updater checks both the
manifest filename and its signed `node-alpine` scope. API releases use
`target=linux` on both init systems. Docker deployments use image tags.

## Configure a systemd host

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

## Configure an Alpine node

When using the installer's automatic update flags, verify that OpenSSL 3 is
available and that crond runs `/etc/periodic/daily/edge-node-update`. The
installer reads the pinned public key and writes the settings to
`/etc/edge-node/update.env`. Keep only one update schedule per component.

For manual setup, install the same pinned public key at `/etc/edge-node/update.pub`. Alpine's
periodic jobs can invoke the signed updater. Set the channel, serial floor
and HTTPS origin in a root-owned mode 0700 file named
`/etc/periodic/15min/edge-node-update`. Verify that crond runs this directory.
Remove the job before maintenance. The serial and rollback rules above
apply to each OpenRC installation.

~~~sh
#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export EDGE_UPDATE_URL=https://releases.example.net/edge
export EDGE_UPDATE_CHANNEL=canary
export EDGE_UPDATE_MIN_SERIAL=2026122901
exec /opt/edge-node/current/auto-update.sh node
~~~
