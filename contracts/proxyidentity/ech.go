package proxyidentity

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"strings"

	"edge.local/platform/contracts/netpolicy"
)

// DeriveECH deterministically derives an RFC 9460 X25519 ECHConfigList and
// matching server key PEM for a service and outer public SNI.
func DeriveECH(secret, serviceID []byte, publicName string) (configPEM, keyPEM string, err error) {
	name := strings.ToLower(strings.TrimSpace(publicName))
	if len(secret) < 32 || len(serviceID) != 16 || !netpolicy.DNSName(name) || len(name) > 253 {
		return "", "", ErrUnsupported
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("edge.subscription.v1:ech-private:"))
	mac.Write(serviceID)
	mac.Write([]byte{0})
	mac.Write([]byte(name))
	scalar := mac.Sum(nil)

	priv, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return "", "", ErrUnsupported
	}
	pub := priv.PublicKey().Bytes()

	// Build ECHConfig body matching RFC 9460 / sing-box ech_shared.go.
	// 1(config_id) + 2(kem_id) + 2(pub_len) + 32(pub) + 2(suites_len) + 12(3 suites) + 1(max_name_len) + 1(name_len) + len(name) + 2(ext_len)
	bodyLen := 1 + 2 + 2 + len(pub) + 2 + 12 + 1 + 1 + len(name) + 2
	echConfig := make([]byte, 0, 4+bodyLen)
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0xfe0d)
	echConfig = binary.BigEndian.AppendUint16(echConfig, uint16(bodyLen))
	echConfig = append(echConfig, 0) // config_id
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	echConfig = binary.BigEndian.AppendUint16(echConfig, uint16(len(pub)))
	echConfig = append(echConfig, pub...)
	echConfig = binary.BigEndian.AppendUint16(echConfig, 12)
	for _, aead := range []uint16{0x0001, 0x0002, 0x0003} {
		echConfig = binary.BigEndian.AppendUint16(echConfig, 0x0001) // KDF: HKDF-SHA256
		echConfig = binary.BigEndian.AppendUint16(echConfig, aead)
	}
	echConfig = append(echConfig, 0) // maximum_name_length
	echConfig = append(echConfig, byte(len(name)))
	echConfig = append(echConfig, name...)
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0) // extensions

	configBytes := make([]byte, 0, 2+len(echConfig))
	configBytes = binary.BigEndian.AppendUint16(configBytes, uint16(len(echConfig)))
	configBytes = append(configBytes, echConfig...)

	privBytes := priv.Bytes()
	keyBytes := make([]byte, 0, 4+len(privBytes)+len(echConfig))
	keyBytes = binary.BigEndian.AppendUint16(keyBytes, uint16(len(privBytes)))
	keyBytes = append(keyBytes, privBytes...)
	keyBytes = binary.BigEndian.AppendUint16(keyBytes, uint16(len(echConfig)))
	keyBytes = append(keyBytes, echConfig...)

	configPEM = string(pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: configBytes}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: keyBytes}))
	return configPEM, keyPEM, nil
}

// Hysteria2ObfsPassword derives a deterministic Salamander obfs password for a service.
func Hysteria2ObfsPassword(secret []byte, serviceID string) (string, error) {
	if len(secret) < 32 || serviceID == "" {
		return "", ErrUnsupported
	}
	return Password(secret, "hysteria2-obfs", serviceID, serviceID, 1, 32)
}
