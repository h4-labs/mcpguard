# Changelog

All notable changes to `mcpguard` are documented here.

## [Unreleased]

### Fixed
- Quoted and env-bound all composite action inputs in `action.yml` (fixing unquoted `${{ inputs.path }}`).
- Expanded Go/TypeScript SSRF and traversal parity (`198.18.0.0/15`, `TEST-NET-1/2/3`, `2002::/16`, `2001::/32`, NAT64, `fec0::/10`, userinfo, legacy IPv4, fixed-point percent-decoding).

## [0.4.2] - 2026-12-22
- Previous tagged release.
