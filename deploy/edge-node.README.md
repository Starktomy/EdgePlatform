# EdgeNode installation

This package contains the EdgeNode management process and its hardened
systemd unit. The process establishes mTLS control connections to the
configured EdgeAPI replicas and stores its identity, session fencing data,
durable receipts, and telemetry sequence in a private state directory.

## Install

Create a dedicated service account and release directory on each node.

~~~bash
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin edge-node
install -d -o root -g edge-node -m 0750 /opt/edge-node/releases
install -d -o edge-node -g edge-node -m 0700 /var/lib/edge-node /run/edge-node
install -d -o root -g edge-node -m 0750 /etc/edge-node
install -m 0644 edge-node.service /etc/systemd/system/edge-node.service
~~~

Verify the archive digest against a trusted build record before unpacking it.
For a fresh machine, follow the manual steps below so enrollment finishes
before the first start. An already enrolled machine without a release can
instead use `install.sh node ARCHIVE VERSION`. The installer starts the
service and refuses to overwrite an existing `current`.

For later releases, use `upgrade.sh node ARCHIVE VERSION`. Both scripts require
`flock`. They verify the included checksums and switch `current` atomically.
The upgrade checks service activity and can probe a direct readiness URL.
Startup or readiness failure restores the previous release. Apply any changes
to the installed unit separately.

~~~bash
VERSION=replace-with-release-id
RELEASE="/opt/edge-node/releases/$VERSION"
install -d -m 0755 "$RELEASE"
tar --no-same-owner -xzf edge-node-linux-amd64.tar.gz --strip-components=1 -C "$RELEASE"
(cd "$RELEASE" && sha256sum -c SHA256SUMS)
ln -s "$RELEASE" "/opt/edge-node/.next-$VERSION"
mv -Tf "/opt/edge-node/.next-$VERSION" /opt/edge-node/current
systemctl daemon-reload
~~~

Registration remains an explicit operation. Place the device CA and
single-use enrollment token in private files, then run the binary as the
service account.

~~~bash
install -o edge-node -g edge-node -m 0400 machine-ca.pem /etc/edge-node/machine-ca.pem
install -o edge-node -g edge-node -m 0400 enrollment.token /run/edge-node/enrollment.token
runuser -u edge-node -- /opt/edge-node/current/edge-node enroll \
  --endpoints control-a.example.net:7443,control-b.example.net:7443 \
  --ca /etc/edge-node/machine-ca.pem \
  --token-file /run/edge-node/enrollment.token \
  --state /var/lib/edge-node
rm -f /run/edge-node/enrollment.token
systemctl enable --now edge-node.service
~~~

The `run` command starts only the management process. Proxy, CDN and routing
workers are enabled by an explicit local service configuration and use
separate state directories. A routing-enabled node must also provide the
approved `--routing-state` directory and the restricted `edge-router` worker.

## Machine CA rotation

Before EdgeAPI activates a new machine CA, stop the node and install a public
bundle containing both the current CA and the new CA. The `trust` command
validates the file and verifies that it still accepts the node's current
certificate, then updates `state.json` with one synced atomic rename.

~~~bash
systemctl stop edge-node.service
runuser -u edge-node -- /opt/edge-node/current/edge-node trust \
  --ca /etc/edge-node/machine-ca.pem --state /var/lib/edge-node
systemctl start edge-node.service
~~~

After EdgeAPI commits and retires the old CA, the node can renew onto the new
CA. Once every node has renewed, a bundle containing only the active CA may be
installed the same way. `trust` refuses a bundle that does not verify the
node's current certificate and never prints private material.

The package is built for the matching Linux architecture. Build a separate
release for arm64 or another target and verify its checksum before install.
