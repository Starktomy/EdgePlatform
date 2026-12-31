-- The second table-level check in the pinned baseline limits proxy profiles.
-- Keep the independent Vision flow restriction intact.
ALTER TABLE proxy_services
 DROP CONSTRAINT CONSTRAINT_2,
 ADD CONSTRAINT proxy_service_profile CHECK (
  (protocol IN ('http','socks5') AND link_transport='tcp' AND security_mode IN ('tls','none'))
  OR (protocol IN ('vless','vmess','trojan') AND link_transport IN ('tcp','ws','grpc','http','httpupgrade') AND security_mode IN ('tls','none'))
  OR (protocol IN ('vless','trojan') AND link_transport IN ('tcp','grpc','http') AND security_mode='reality')
  OR (protocol IN ('hysteria','hysteria2','tuic','naive') AND link_transport='quic' AND security_mode='tls')
  OR (protocol IN ('anytls','naive') AND link_transport='tcp' AND security_mode='tls')
  OR (protocol IN ('shadowsocks','mieru') AND link_transport IN ('tcp','udp') AND security_mode='native')
  OR (protocol='shadowtls' AND link_transport='tcp' AND security_mode='native')
 );

ALTER TABLE singbox_releases
 ADD COLUMN requires_v114 BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE proxy_realms
 SET allowed_protocols=JSON_ARRAY_APPEND(allowed_protocols,'$','shadowtls'),revision=revision+1
 WHERE id=UNHEX('a7f2e0b1c3d44e5f8a9b0c1d2e3f4a5b') AND name='edge-subscription-singbox'
 AND JSON_CONTAINS(allowed_protocols,'"shadowtls"')=0;
