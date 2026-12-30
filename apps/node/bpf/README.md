# XDP 加载与内核回归

这是 EdgeNode 主机防护的第一版数据面。[整体设计](../../../docs/spec/fabric.md)说明内核与业务层的边界。[EdgeNode 加载器](../internal/security/xdp.go)使用受限的本机配置，默认关闭。见[主机授权与回退](../../../deploy/security.md)。

在已授权的隔离 Linux 测试环境准备 Clang 的 BPF 后端、系统 UAPI 头文件、C 编译器、libbpf 开发包和内核 BPF 测试权限。从仓库根目录运行 `make xdp-check`。目标为小端 Linux。测试通过 [BPF_PROG_RUN](https://docs.kernel.org/bpf/bpf_prog_run.html) 在内核内运行合成报文，关闭对象时释放临时 map。没有启用真实帧发送、接口挂载、bpffs 固定或流量生成。

- `edge_listeners` 必须精确指定入站接口、IP 版本、目的地址、协议、端口、代次、模式和截止时间。仅允许专属 TCP 80/443 初始 SYN 和 UDP 443。UDP 模式也会影响存量数据报，需显式授权。不能把只针对新会话的策略下推为 UDP 全包拒绝。
- `edge_denies` 额外匹配来源单地址和限时条目，监听与名单必须同时有效且代次一致。截止时间以当前启动周期的 `CLOCK_BOOTTIME` 纳秒计。过期条目立即失去效力，管理端还需回收失效键。固定容量 map 在数据面无插入操作。
- `edge_counts` 分 CPU 统计观察与丢弃。缺少策略、未授权地址、已有 TCP 流量、VLAN、IP 选项、分片及 IPv6 扩展头都交回后续网络栈。XDP_PASS 不会绕过原有内核防火墙。

执行 `bash tests/security_netns.sh` 需要有权限创建私有网络和挂载命名空间的 Linux 环境，以及 iproute2、nftables、util-linux 和 Python 3。脚本在没有默认路由的双栈 veth 对上测试 SSH 救援、BGP 和隧道保留端口、IPv4 TCP 与 IPv6 UDP 观察和丢弃、失败批次回滚、撤销、内核超时和重复清理。还会用执行单元的能力集重新加载专用对象，检查竞争挂载和缺失映射。所有挂载均使用临时 bpffs，不改变主机网卡。

目标机不需要安装编译工具。可以在可信构建机运行 `CGO_ENABLED=0 go test -c -trimpath -o security.test ./apps/node/internal/security`，指定与目标相符的 Go 架构。将测试程序和同一版本节点包中的 `edge_filter.bpf.o` 放在目标机 root 持有的 0700 临时目录中。核对文件摘要、所有者和目录路径，确保普通用户无法替换文件或父目录。以 root 执行 `bash tests/security_netns.sh --prebuilt "$dir"`，结束后删除本次临时文件。

部署前独立核实专属接口、监听地址、控制和救援路径以及驱动。默认以通用 XDP 模式加载，仅维护专用链接及其映射，不替换其他程序。未核实的转发地址、共享端口及承载控制流量的入口不得启用。节点包构建需要 clang 的 BPF 后端、系统 UAPI 头文件及 libbpf 开发头文件。
