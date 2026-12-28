# Third-party notices

The optional subscription data plane in `internal/singbox` links
`github.com/cedar2025/sing-box` at commit
`2e665cb7e295` (`v1.14.0-alpha.2.0.20260316103356-2e665cb7e295`), a
derivative of `github.com/sagernet/sing-box`. That upstream project is
distributed under GPL-3.0-or-later and has additional name/association
terms. The fork is pinned by `go.mod` and is not maintained in this
repository.

Building and distributing the `edge-proxy` binary with this module creates
GPL obligations for the resulting binary. Before a public release, the
project owner must decide how to satisfy those obligations or build the
subscription worker as a separately distributed executable. This notice is
not legal advice.

The existing HTTP/SOCKS5 forward handler is implemented independently in
Go. No Xray-core code is included, and Xray-only transports such as XHTTP
and SplitHTTP are excluded at the shared policy boundary.
