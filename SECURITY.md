# Security Policy

## Supported Scope
`bloodainer` targets **rootless Apple Silicon (macOS 15+ arm64)** using `Hypervisor.framework` with `com.apple.security.hypervisor` (ad-hoc signed for local builds).

## Cryptographic & TLS Boundary
- Blood `0.0.x` marks its built-in cryptography and TLS packages as **unaudited / not for production**.
- `bloodainer` will **never** use pre-alpha built-in Blood TLS/crypto for OCI registry pulls or authentication. Any TLS/digest verification must go through an audited native library (Apple `Security.framework` / `CommonCrypto`, `OpenSSL`, or `AWS-LC`).

## Hardening Guarantees
- Unix domain sockets are created with atomic `0600` permissions (`umask(0177)` / `listen_with_mode(..., 0o600)`).
- Connected peers are verified against the daemon owner UID (`Unix.peer` / `getpeereid`).
- Raw and percent-encoded path traversal (`..`, `\`, `%2e%2e`, `%5c`, `%2f`, `%00`) and invalid container/network/volume/image names are rejected with `400 Bad Request`.
- HTTP request bodies are capped at `256 KiB` (`413 Payload Too Large`), and malformed/conflicting duplicate `Content-Length` headers are rejected.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on `iambsp/bloodainer`. Do not open public issues with exploit details.
