# Third-party notices

The optional subscription data plane in `internal/singbox` links
`github.com/Starktomy/sing-box` at commit
`81c8d3aecb25` (`v1.14.12-0.20261228112128-81c8d3aecb25`), a
derivative of `github.com/sagernet/sing-box` based on the official
`stable` branch after v1.14.11. It retains the Cedar2025 Mieru protocol
addition and multi-user update hooks. The upstream project is distributed
under GPL-3.0-or-later and has additional name/association terms. The fork
is pinned by `go.mod` and maintained in `Starktomy/sing-box`.

Building and distributing the `edge-proxy` binary with this module creates
GPL obligations for the resulting binary. Before a public release, the
project owner must decide how to satisfy those obligations or build the
subscription worker as a separately distributed executable. This notice is
not legal advice.

The existing HTTP/SOCKS5 forward handler is implemented independently in
Go. No Xray-core code is included, and Xray-only transports such as XHTTP
and SplitHTTP are excluded at the shared policy boundary.
