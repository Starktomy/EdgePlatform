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
install -d -o edge-node -g edge-node -m 0700 /var/lib/edge-node
install -m 0644 edge-node.service /etc/systemd/system/edge-node.service
~~~

The package includes `install.sh` and `upgrade.sh`. They extract into a
versioned directory, verify the included `SHA256SUMS`, switch `current`
atomically and restart the service. A failed readiness check restores the
previous directory.

~~~bash
VERSION=replace-with-release-id
RELEASE="/opt/edge-node/releases/$VERSION"
install -d -m 0755 "$RELEASE"
tar --no-same-owner -xzf edge-node-linux-amd64.tar.gz --strip-components=1 -C "$RELEASE"
(cd "$RELEASE" && sha256sum -c SHA256SUMS)
ln -s "$RELEASE" "/opt/edge-node/.next-$VERSION"
mv -Tf "/opt/edge-node/.next-$VERSION" /opt/edge-node/current
systemctl daemon-reload
systemctl enable --now edge-node.service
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
~~~

The `run` command starts only the management process. Proxy, CDN and routing
workers are enabled by an explicit local service configuration and use
separate state directories. A routing-enabled node must also provide the
approved `--routing-state` directory and the restricted `edge-router` worker.

The package is built for the matching Linux architecture. Build a separate
release for arm64 or another target and verify its checksum before install.
