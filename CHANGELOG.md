# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

...

## [0.3.1] - 2026-12-15

### Added

- CommonJS projects can now load the package with `require()` on Node.js versions that support loading ES modules that way (20.19+ and 22.12+).
- The package now includes its TypeScript source, so source maps and "go to definition" resolve to the original code.

### Fixed

- Audiences and issuer metadata URLs that contain raw ASCII tabs or newlines are rejected again with zod 4.6 and later. That zod release removes those characters while it validates a URL, so the verifier could accept, for example, an audience of `https://rp.example\t.com` as `https://rp.example.com`. URL fields now keep the value exactly as received, so a leading or trailing space in an audience is also rejected rather than trimmed.

## [0.3.0] - 2026-12-14

### Changed

- `verifyEmailToken()` now checks the key-binding signature, presentation hash and issuer safety before any DNS or HTTP request. Its signature and return type are unchanged.
- **Breaking change for the staged API.** Move key binding from the end of verification to immediately after `validateExpectedValues()`. Call `preflightKeyBinding()` in place of `verifyKeyBinding()` and pass its successful result’s `value` as the `token` input to `verifyDnsDelegation()`. Finish with `verifyIssuerSignature()`.
- Replaced `KeyBindingVerifiedToken` and `KeyBindingVerifiedTokenSchema` with `KeyBindingPreflightToken` and `KeyBindingPreflightTokenSchema` for the intermediate result. Use `VerifiedEmail` and `VerifiedEmailSchema` for the final email returned by `verifyEmailToken()`.
- Issuer metadata must now include an `issuer` that exactly matches the DNS-delegated HTTPS origin. A missing or mismatched value returns `METADATA_INVALID` before the verifier requests signing keys.

## [0.2.0] - 2026-09-07

### Added

- Added optional caller cancellation, an overall verification timeout, and per-operation timeouts for DNS, hostname, metadata, and JWKS requests.
- Added `REQUEST_ABORTED` and `REQUEST_TIMEOUT` verification errors, plus exported schemas and types for request timeout configuration.
- Added a complete Next.js example application and hosted demo showing the browser-to-server verification flow.

## [0.1.0] - 2026-08-20

### Added

- Initial release with end-to-end EVT and KB-JWT verification, including expected-value checks, DNS delegation, issuer signatures, and key binding.
- Added structured verification results, injectable network and clock dependencies, and safeguards for issuer requests.

[Unreleased]: https://github.com/philnash/email-verification-api/compare/v0.3.1...HEAD
[0.3.0]: https://github.com/philnash/email-verification-api/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/philnash/email-verification-api/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/philnash/email-verification-api/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/philnash/email-verification-api/releases/tag/v0.1.0
