//go:build linux && badlinkname

package singbox

import (
	"os"

	"github.com/sagernet/sing-box/common/ktls"
)

const KernelTLSBuilt = true

func kernelTLSAvailable(rx bool) bool {
	// The upstream probe may invoke modprobe when run as root. Require
	// host provisioning before checking support for the requested direction.
	if _, err := os.Stat("/sys/module/tls"); err != nil {
		return false
	}
	support, err := ktls.KernelSupport()
	return err == nil && support.TLS && support.TLS_Version13 && (!rx || support.TLS_Version13_RX)
}
