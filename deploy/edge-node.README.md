# EdgeNode installation

The node archive contains the EdgeNode controller, the router, proxy and
Pingora workers, service definitions and the release scripts. Select workers
on each host. Routing uses the system BIRD 2 package and kernel WireGuard.
An enrolled controller can also operate alone.

## Quick start across Debian, Ubuntu, RHEL and Alpine

For a fresh host running either **systemd** or **Alpine OpenRC**, download
[install-node.sh](https://github.com/Starktomy/EdgePlatform/releases/download/v1.0.3/install-node.sh)
(or use your control plane's `/api/v1/public/node-installer` endpoint and the
onboarding wizard in EdgeConsole). Installation runs via the bundled Go
`edge-node install` binary with zero Python dependency. `--modules cdn` defaults
`--listen` to `0.0.0.0:443` and no longer requires `--allow-origin` at install time:

~~~sh
sh /root/install-node.sh --endpoints control.example.net:7443 \
  --ca /root/machine-ca.pem --modules cdn,proxy
~~~

For pure `cdn` / `proxy` nodes without BGP, WireGuard or host XDP, see the
unprivileged read-only container setup in
[deploy/docker/edge-node](docker/edge-node/README.md).

## Alpine Linux and OpenRC

For a fresh host running OpenRC, [install-node-alpine.sh](https://github.com/Starktomy/EdgePlatform/releases/download/v1.0.3/install-node-alpine.sh)
installs dependencies and downloads the v1.0.3 node archive with pinned
SHA-256 digests. Run the downloaded script as root using BusyBox sh.
The archive contains four executables: `edge-node`, `edge-router`,
`edge-proxy` and `edge-cdn`. The `edge-bird` OpenRC service runs the
distribution's `/usr/sbin/bird`. It is enabled only on routers.

~~~sh
sh /root/install-node-alpine.sh --endpoints control.example.net:7443 \
  --ca /root/machine-ca.pem --modules router --router-id 192.0.2.10
~~~

Replace the endpoint and router ID. Supply only the public machine CA.
The script prompts without echo for a one-time enrollment token after
downloading and checking the archive. For unattended enrollment, store it
in `/root/edge-enroll/enrollment.token` (root, 0600, directory 0700).
Keep the original input and node state to retry a lost registration response.
The [1Panel example](https://github.com/Starktomy/EdgePlatform/tree/main/deploy/docker/1panel)
provides a download in the staff console under Platform settings → Node control.
The script includes the current endpoint and public CA. Download it again after changing either.

Omit both router flags to install the controller alone. Select `--modules proxy`
for a loopback test target, or explicitly permit outbound public targets
with `--public-egress`. For `--modules cdn`, provide `--cdn-listen IP:PORT`
and at least one `--allow-origin IP:PORT` for a permitted remote public
origin. Add `--http3` for QUIC. Combine modules with commas. Existing
root-only `cdn.env` and `proxy.env` files in the enrollment directory can
supply custom settings instead. Use `--archive FILE` to reuse a local
v1.0.3 package. Alpine package repositories must still be available.
The installer leaves host filtering, SSH and route announcements unchanged.
For an existing installation use the upgrade procedure below.

### Manual package preparation

Use `edge-node-alpine-amd64.tar.gz` on x86_64 or
`edge-node-alpine-arm64.tar.gz` on aarch64. The CDN worker uses musl,
libgcc and the host OpenSSL 3 libraries. The systemd archive targets glibc.
Use a persistent Alpine system with OpenRC, Python 3.12 or newer and mount
namespace support. The tested runtime is Alpine 3.25.1.

Run as root. Install the first group on every node, the second for workers,
and the final group only on routers. The `bird2` package provides both
`bird` and `birdc`. Check that the distribution's `bird` service is stopped
and absent from all runlevels before enabling routing. Resolve any existing
peers, interfaces and listener conflicts before enrollment.

~~~sh
apk add --no-cache bash ca-certificates coreutils curl diffutils findutils flock \
  openssl python3 runuser setpriv shadow tar
apk add --no-cache iproute2-ss libgcc
apk add --no-cache bird2 iproute2 wireguard-tools-wg
~~~

Verify the release digest independently before extraction. Set `VERSION`,
`ARCHIVE` and export `EDGE_RELEASE_SHA256`. Use the same root-only input
directory, one-time token, CA and optional module files described below.
Replace the example endpoint and router ID. Omit both router flags for a
controller alone.

~~~sh
printf '%s  %s\n' "$EDGE_RELEASE_SHA256" "$ARCHIVE" | sha256sum --strict -c -
mkdir package
tar --no-same-owner --strip-components=1 -xzf "$ARCHIVE" -C package
package/setup-openrc.py node "$ARCHIVE" "$VERSION" /root/edge-enroll \
  --endpoints control.example.net:7443 --modules router --router-id 192.0.2.10
rc-service edge-node ready
rc-service edge-router ready
birdc -s /run/edge-bird/bird.ctl show protocols
~~~

Use a single assignment per module file, owned by root with mode 0600.
Blank lines and whole-line comments are allowed. The launcher splits
arguments without shell expansion. Each service uses its own OpenRC
supervisor in the default runlevel. Check `rc-service edge-node status`
and syslog. The `ready` command checks the child process. Verify the live
control session with a probe in EdgeConsole. For a controller restart use
`rc-service edge-node restart`. BIRD, router, CDN and proxy stay running.
The upgrade commands below work with the Alpine archive and preserve the
existing enrollment. See [signed updates](updates.md) for scheduling.

For host protection, follow the [OpenRC instructions](security.md#alpine-openrc).
The optional `edge-node-security` service runs independently of the controller.
It accepts signed policies, receives trusted local rsyslog records, updates
nftables and refreshes XDP leases even during a controller outage. Configure
the local rescue addresses and pin the cluster key before enabling it.
Use a regular upgrade for changes to an active guard's shared EdgeNode
executable, service or BPF object. An ordinary controller restart leaves
the guard running.

## Automated systemd setup

For a new host, use the executable `setup-systemd.py` in the verified node
archive as root. This is an alternative to the manual installation below.
It requires Linux systemd, Python with the tarfile data filter (3.11.4+),
Bash, OpenSSL, GNU tar and coreutils, awk, diff, util-linux and useradd.
Provide `ss` from iproute2 when enabling workers. Install system BIRD 2 for
routers and check for conflicting services, interfaces and listeners first.
The installer leaves existing units and installed controllers untouched.

Set `ARCHIVE`, `VERSION` and the exported `EDGE_RELEASE_SHA256` from a trusted
release. Use a root-owned input directory with mode 0700. Place the public
`machine-ca.pem` and the machine's one-time `enrollment.token` there.
Use regular files owned by root and mode 0600. Never copy the CA private key
or API secrets to an EdgeNode. The following example assumes the unpacked
package is in `package/`.

~~~bash
package/setup-systemd.py node "$ARCHIVE" "$VERSION" /root/edge-enroll \
  --endpoints control.example.net:7443
~~~

To install a router with two API endpoints, run the following command
instead. Set a unique IPv4 router ID. No WireGuard link is activated until
a corresponding BGP-enabled plan is deployed.

~~~bash
package/setup-systemd.py node "$ARCHIVE" "$VERSION" /root/edge-enroll \
  --endpoints control-a.example.net:7443,control-b.example.net:7443 \
  --modules router --router-id 192.0.2.10
~~~

For proxy or CDN workers pass `--modules proxy`, `--modules cdn` or a
comma-separated combination such as `router,proxy,cdn`. Place the matching
`proxy.env`, `cdn.env` and optional `router.env` in the input directory
using the settings table below. The installer replaces `@MACHINE_ID@`
with the enrolled machine ID. Do not enable public egress by default.

The script creates a dedicated account, registers as that account, preserves
the machine state, removes the input token after enrollment and installs only
the selected systemd services. Confirm that the machine is online in
EdgeConsole and check a fresh probe receipt. If the enrollment response is
lost, retry with the same input and state. If enrollment succeeded but
service activation failed, keep the identity and environment files and retry
only `install.sh` with the original module and router settings. A controller
restart leaves the workers and BIRD running.

## Install

Start with a verified package on a clean machine. Run as root. Use a digest
obtained separately from the build system. Both scripts require Bash, GNU
tar and coreutils, diff, flock and systemd. Worker hosts also need `ss` from
iproute2 to check that their Unix sockets are listening.

~~~bash
set -eu
VERSION=replace-with-release-id
ARCHIVE=/var/tmp/edge-node-linux-amd64.tar.gz
export EDGE_RELEASE_SHA256=replace-with-trusted-digest
printf '%s  %s\n' "$EDGE_RELEASE_SHA256" "$ARCHIVE" | sha256sum -c -
STAGE=$(mktemp -d)
tar --no-same-owner --strip-components=1 -xzf "$ARCHIVE" -C "$STAGE"
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin edge-node
install -d -o edge-node -g edge-node -m 0700 /var/lib/edge-node /run/edge-node
install -d -o root -g edge-node -m 0750 /etc/edge-node
install -o edge-node -g edge-node -m 0400 machine-ca.pem /etc/edge-node/machine-ca.pem
install -o edge-node -g edge-node -m 0400 enrollment.token /run/edge-node/enrollment.token
install -o root -g edge-node -m 0750 "$STAGE/edge-node" /run/edge-node/edge-node
runuser -u edge-node -- /run/edge-node/edge-node enroll \
  --endpoints control-a.example.net:7443,control-b.example.net:7443 \
  --ca /etc/edge-node/machine-ca.pem --token-file /run/edge-node/enrollment.token \
  --state /var/lib/edge-node
rm -f /run/edge-node/enrollment.token /run/edge-node/edge-node
~~~

Keep the printed machine ID. Prepare the host settings below before starting
the controller. For a router, first install BIRD 2 and ensure that another
daemon does not own the same peers or ports. The installer leaves unrelated
services untouched. Use the approved IPv4 router ID for the initial
device-only configuration. Existing BIRD configuration is checked in place.

| Selected module | Local settings under `/etc/edge-node` |
| --- | --- |
| `router` | Optional `router.env` with `EDGE_ROUTER_ARGS=--bird-site /etc/edge-router/site.conf` for trusted local policy. Keep this file root-owned and readable by the edge-node group with mode 0640 |
| `proxy` | `proxy.env` with `EDGE_PROXY_ARGS=--allow-target 127.0.0.1:18080` for an isolated origin. Use `EDGE_PROXY_ARGS=--public-egress` only on an approved outbound node |
| `cdn` | `cdn.env` with `EDGE_CDN_ARGS=--machine MACHINE_HEX --listen 192.0.2.10:443 --allow-origin YOUR_PUBLIC_ORIGIN_IP:80`. Replace both addresses and the machine ID. Only use approved public origins on other hosts. Private, local, mapped and special-purpose addresses prevent worker startup |

CDN serves HTTP/1.1 and HTTP/2 over TLS. To enable HTTP/3, append
`--http3` to the same `EDGE_CDN_ARGS` line. Reserve UDP on the HTTPS
address and port, allow TCP and UDP through every firewall, and restart
only `edge-cdn` with systemd or OpenRC. A UDP bind conflict prevents startup.
Republish and check the receipt. Use an external HTTP/3-capable client
with `curl --http3-only` to verify the public path. Remove the flag and
restart the worker to withdraw HTTP/3 advertisements.

For HTTP/3 upstreams select `h3` on the site independently of the visitor
listener. Allow the exact public origin IP and port with `--allow-origin`,
permit outbound UDP and set the origin Host and TLS server name. Ensure
`/etc/ssl/certs/ca-certificates.crt` is current. Check for `origin_http3`
in the CDN worker features before publishing. Verify a cold fetch against
the origin access log. A local listener receipt cannot prove UDP egress.
To change back, publish an explicit `https` origin revision.

Set machine-wide memory and disk budgets in the console's CDN machine
release form. Each tier accepts a separate MiB value and zero turns it off.
Without a published budget the worker defaults to 32 MiB of memory and
no disk. A disk budget uses `/var/lib/edge-node/cdn/cache` by default.
Use `--memory-cache-bytes` and `--disk-cache-bytes` to set local defaults
and enforce lower ceilings than 4 GiB and 16 GiB respectively. The old
`--cache-bytes` option sets the disk ceiling. The limits apply to cached
objects. Leave headroom for process memory, filesystem overhead, logs and
durable usage records. Set a positive site TTL. Eligible public GETs up to
64 KiB can use both tiers. Larger identity-encoded responses stream to disk
when their declared length plus metadata fits the budget. Single byte ranges
can reuse complete files or validated 206 responses with matching strong
ETags. Sites using CRS skip media caching. Strict response inspection still
limits a response to 512 KiB. Upgrade the worker before publishing changes.

On Alpine, keep the cache on a persistent filesystem. The OpenRC launcher
uses private tmpfs for `/tmp` and a non-recursive bind for worker state.
For a separate disk mount it outside the masked state tree, for example
at `/var/cache/edge-cdn`, then point `--cache-dir` at a dedicated, empty
`objects` subdirectory owned by the service user with mode 0700. Check
the mount before starting OpenRC. Under systemd, allow any external
directory explicitly in `ReadWritePaths=`. The worker warns about RAM-backed
storage and declines fills near the block or inode reserve. Review cache
usage, evictions, pending bytes and failed writes on the Machines page.

For country and subdivision rules append `--geo-mmdb /usr/share/GeoIP/GeoLite2-City.mmdb`
to `EDGE_CDN_ARGS`. A Country database works for country rules alone.
ASN rules require `--asn-mmdb /usr/share/GeoIP/GeoLite2-ASN.mmdb`.
Supply and maintain these files on every selected CDN host. They are optional
unless a published policy uses the corresponding matcher. The service user
needs read access outside the masked `/etc/edge-node` directory. Restart
`edge-cdn` after refreshing the files. A missing required database prevents
activation of the new snapshot.

Upgrade the API to migration 025, then the controller and CDN worker, before
republishing sites to collect WAF events. Limits and browser clearance are
local to the worker. Keep a browser on one worker while it completes a
challenge. Review body rules in observe mode before enforcing them. Enforcing
rules that require inspection reject compressed or oversized bodies.
Requests without a declared length are bounded while reading. The inspection budget is 64 KiB.

Set the initial comma-separated worker list, for example `router` or
`proxy,cdn`. Omit it for a controller alone. The installer writes
`node.env` once. An existing file takes precedence and must use the standard
state paths. Keep overrides in systemd drop-ins and host environment files.

~~~bash
EDGE_NODE_MODULES=router EDGE_ROUTER_ID=192.0.2.10 \
  "$STAGE/install.sh" node "$ARCHIVE" "$VERSION"
rm -rf -- "$STAGE"
~~~

## Worker state isolation

Worker units mount a read-only temporary view of `/var/lib/edge-node` and
bind only their own state back into that view. The router can also write
the BIRD configuration directory. BIRD sees the configuration read-only.
The proxy and CDN have no direct view of the BIRD runtime, controller
state or sibling data directories. Their environment files are read by
the service manager or its launcher. Put runtime material inside the corresponding worker directory.
All processes still share a Unix account for local RPC. Use separate
machines for mutually untrusted workloads.

Apply the new unit files in a full node upgrade. Existing BIRD processes
keep their current mount namespace until their next planned restart.
Do not restart BIRD just to restart the controller.

## Upgrade

The controller owns the EdgeAPI session and configuration delivery. Each
worker has its own systemd unit and restart policy. For a controller restart
run `systemctl restart edge-node.service`. Check the new session epoch in
EdgeConsole and the BGP establishment times with
`birdc -s /run/edge-bird/bird.ctl show protocols`. BIRD, kernel WireGuard,
the router, proxy and CDN keep running during this operation. Proxies that
require distributed admission still depend on the controller for new and
renewed leases. Existing grants and certificates keep their expiry times.

Verify a new archive independently and use a new version identifier.

~~~bash
EDGE_RELEASE_SHA256=replace-with-trusted-digest \
  /opt/edge-node/current/upgrade.sh node /var/tmp/edge-node-linux-amd64.tar.gz NEW_VERSION
~~~

For a controller hotfix, use the verified **new package's** `upgrade.sh`
with `--controller-only` before `node`. The script checks that every
selected worker is active and its executable and rendered unit match the
installed version. A mismatch stops the operation before activation. Plan
a full upgrade for releases with changed workers.

When a machine operator assigns the first forward proxy in EdgeConsole,
EdgeAPI initializes the loopback HTTP and SOCKS5 listener ports in the same
transaction. The defaults are 18080 and 18081. Supply two different ports
in the range 1024 to 65535 to override both. Leaving them empty on a
replacement preserves the previous ports. Only one machine can hold the
forward assignment.

The proxy stays in loopback-origin mode unless its service environment explicitly
contains `--public-egress`. Public egress validates literal and DNS
destinations against global-unicast policy, rejects mixed public/private DNS
answers, supports IPv4 and IPv6 source bindings and keeps the listener and
control socket private. SOCKS5 UDP associations are tied to the authenticated
TCP peer and close with it. A `proxy.json` egress map is host-owned and must
contain only addresses assigned to this machine.

Before selecting a managed egress pool, add the approved sources to
`/var/lib/edge-node/proxy/proxy.json`. Use the `edge-node` owner and mode
`0600`. Merge the field into any existing file so legacy mappings survive.
The following addresses are documentation examples. Substitute addresses
assigned to this host.

~~~json
{"version":1,"allowed_sources":["192.0.2.12","2001:db8::12"]}
~~~

Restart the proxy after changing the allowlist. Use EdgeConsole to register
the same pair and select the member for this machine. Wait for the active
and desired revisions to match and verify readiness. A selection does not
create an initial subscription release. If the worker rejects an address,
restore the previous selection before the old lease expires. Remove a
source from the host only after a replacement has been verified.

The script reads the worker list from `node.env`, checks package contents,
refreshes changed units and switches the `current` link. A full upgrade
restarts the controller and changed workers. BIRD stays up during a normal
upgrade. The script checks service activity, listening worker sockets
and an optional direct HTTPS URL. A failed restart or readiness check
restores the previous link and unit files. This does not restore external
configuration, node state or database changes. Confirm the new control
session and peer state in EdgeConsole before upgrading the next host.

For scheduled checks see [signed systemd updates](updates.md).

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


## Optional host protection

Both packages include `security.example.json` and the precompiled
`edge_filter.bpf.o`. The systemd archive includes the socket, service
template and restoration unit. The Alpine archive includes the OpenRC
service and rsyslog output. The controller keeps an empty capability set.
After migration 025, enable only the local mechanisms authorized for this host.
See [security deployment and recovery](security.md) for the pinned key, rescue
addresses, exclusive listener inventory, XDP modes and local rollback.
