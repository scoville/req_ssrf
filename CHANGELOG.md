# Changelog

This changelog follows the [keep a changelog](https://keepachangelog.com/en/1.1.0/)
format. This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Return `{:error, :ip_address}` for an IP address with a trailing dot if
  `allow_ip_address` is `false`.

## [0.2.0] - 2026-09-08

### Changed

- Resolve both address families at the same time. `:timeout` bounds the
  resolution as a whole now.
- Speed up `ReqSSRF.public_address?/1` by around 50x and the check that runs
  for each request by around 3x.

## [0.1.0] - 2026-09-01

### Added

- Add `ReqSSRF.attach/2`, which checks every hop of a `Req` request and halts
  it with `ReqSSRF.BlockedError` if the URL may not be fetched.
- Add `ReqSSRF.check/2` and `ReqSSRF.allowed?/2` for validating a single URL,
  and `ReqSSRF.public_address?/1` for a single IP address.

[Unreleased]: https://github.com/scoville/req_ssrf/compare/0.2.0...HEAD
[0.2.0]: https://github.com/scoville/req_ssrf/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/scoville/req_ssrf/releases/tag/0.1.0
