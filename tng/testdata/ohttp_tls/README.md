# OHTTP TLS test fixtures

Shared by the egress OHTTP native TLS unit tests in `tng` and the OHTTP TLS
integration tests in `tng-testsuite`.

- `ca.pem`: self-signed CA that signs `server_cert.pem`. Ingress tests trust it through `ohttp.tls_ca_certs`.
- `server_cert.pem`: server certificate with SANs `IP:192.168.1.1`, `IP:192.168.1.252`, `IP:127.0.0.1`, and `DNS:localhost`.
- `server_key.pem`: unencrypted PKCS#8 private key matching `server_cert.pem`.

Rotate the certificate and key together so the server certificate stays signed by `ca.pem` and matches `server_key.pem`.