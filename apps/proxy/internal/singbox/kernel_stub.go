//go:build !linux || !badlinkname

package singbox

const KernelTLSBuilt = false

func kernelTLSAvailable(bool) bool { return false }
