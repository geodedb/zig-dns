# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Removed

- `parallel.parallelBatchQuery`, `parallel.parallelCachePrefetch`, `cache_prefetch.prefetchEntriesParallel` and `parallel.task_allocator`: they built query messages but sent none (SONNY-8428).
- `parallel.parallelDnssecValidate` with its types and `dnssec.parallelValidateSignatures`: they checked the record structure only, not the signatures. Use `dnssec.Validator.verifyRrsig` (SONNY-8428).
- `dnssec.Validator.validateNxdomainWithNsec`, `validateNodataWithNsec`, `validateNxdomainWithNsec3`, `validateNodataWithNsec3` and `validateChainOfTrust` with `dnssec.DnskeyRrset`: they covered a part of the proof only. `dnssec.denial` has the complete proofs of RFC 4035 Section 5.4 and RFC 5155 Section 8 for verified records; the recursive resolver builds the chain of trust (SONNY-8428).

### Fixed

- Memory ownership, cleanup and input checks in the resolvers, transports, zone transfer, cache, connection pool, TSIG and zone file parsers. The caches keep at most 100 records per name and type. The connection pool now gives each connection to one caller at a time, so `max_connections_per_server` also limits concurrent callers (SONNY-8428).
- Parallel functions process every item, also when the pool takes only a part (SONNY-8428).
- The recursive resolver judges a reply by the class and owner of its records and by the name just asked; replies to shortened names only lead to the next label. Failed queries go to the next server, and `RecursiveConfig.total_timeout_ms` (default 30 s) limits a whole resolution. Names with a trailing dot and the root name are accepted (SONNY-8428).
- The timeout of a query over TCP, of a pipelined batch and of a zone transfer covers the whole operation, not each read (SONNY-8428).
- The recursive resolver repeats a query over TCP when the reply has the TC bit (SONNY-8428).
- `Client.resolve` in recursive mode returns the addresses of an alias target. `Client.lookupMX` returns only records of the queried name or its aliases (SONNY-8428).
- `dnssec.Validator` builds the canonical form of RFC 4034 Section 6: names in RDATA uncompressed and in lower case, records without duplicates, DS owner in lower case. Signature times are compared as serial numbers. `verifyRrsigInMessage` takes the message that compressed names refer to (SONNY-8428).
- `RecursiveResolver` with `dnssec = true` builds the chain of trust from the trust anchors to the zone of the name (DS and DNSKEY lookups) and validates answers, aliases, wildcard answers and denials of existence. Unsigned data below a trust anchor is `error.DnssecValidationFailed` unless an insecure delegation is proven; `dnssec_strict` returns this error for every result that is not secure, also NXDOMAIN, NODATA and server errors. `ResolveResult.dnssec` is set for these results too (SONNY-8428).
- `doq.parseDoQResponse` returns `error.InvalidResponse` for every length prefix that is longer than the data (SONNY-8428).
- `DoQTransport` connects again after a failed query and returns responses with the ID of the query. `DoQTransport` and `DoHTransport` close their backend once, whether by `Channel.close` or by `deinit` (SONNY-8428).
- `ConnectionPool.acquire` removes closed and expired connections before it counts them, `cleanup` leaves connections in use open and `release` closes those that are too old. `ServerKey` compares the host and not only its hash (SONNY-8428).
- `ZoneTransferClient.ixfr` reads all messages of a response, tells changes from a full zone by the second record, checks the serial in both cases and returns the records of a full zone in the new field `IxfrResult.zone` (release with `IxfrResult.deinit`) (SONNY-8428).
- Zone transfers write out compressed names in RDATA, and a message with fewer records than announced is `error.InvalidResponse`. New `ResourceRecord.expandRdata` and `Name.expandBuf` (SONNY-8428).
- The zone file parser takes the first field of a line without leading blank as the owner in every case, rejects unknown fields before the type, and treats parentheses outside quotes as blanks (SONNY-8428).
- `DnsCache.putNxdomainFromResponse` marks the denied name and the names below it, not the zone of the SOA; a SOA of a zone that cannot hold the name is ignored. An RRset is cached as long as its shortest TTL (SONNY-8428).
- `ClientSubnet` keeps its address by value: `address` is `[16]u8` now. `encode` sets the bits after the prefix to zero (SONNY-8428).
- The key tag of a generated ECDSA SIG(0) key is the tag of its DNSKEY record (SONNY-8428).
- Types, classes, opcodes and response codes without a name are written as `TYPE<n>`, `CLASS<n>`, `OPCODE<n>` and `RCODE<n>` by `zdig` and in traces. New `Type.nameBuf`, `Class.nameBuf` and `types.valueName` (SONNY-8428).
- `zdig +json` escapes record data and writes names like the other formats (SONNY-8428).
- Names and SOA numbers in RDATA are read only within the length of the record, and a name without its end is `error.UnexpectedEnd` (SONNY-8428).
- `StubResolver` asks the next server after SERVFAIL, NOTIMP or REFUSED. If no server does better, the first such reply is the result (SONNY-8428).
- `ResponsePolicyZone.default_action` applies when no rule of the zone matches; the result then has a rule named "default" (SONNY-8428).
- `HappyEyeballs.connect` counts only attempts under way toward `max_parallel_attempts`, so that every address gets its turn (SONNY-8428).
- A `Cache` with `max_entries` 0 stores nothing, and the recursive resolver caches RDATA with its names written out (SONNY-8428).
- `Config.loadFile` and `Config.hasChanged` compile with Zig 0.16, and the Config keeps the text its values point to (SONNY-8428).
- Records whose RDATA is longer than 65535 bytes with its names written out, and SOA records with extra data, are not cached; `ResourceRecord.expandRdata` returns `error.InvalidRdata` for them (SONNY-8428).
- The lookups for the DNSSEC chain of trust are made without QNAME minimization, one for each label at most. If DS or DNSKEY records cannot be fetched, `resolve()` returns `error.DnssecLookupFailed`, with and without `dnssec_strict` (SONNY-8428).

## [0.1.31] - 2026-12-21

### Changed

- Align cli v0.1.16, config v0.1.20, thread-pool v0.2.12, otel v0.1.32 for Geode (SONNY-6477). Includes serial operations when the pool is disabled (SONNY-4867).

### Fixed

- `net_compat.Address.eql` no longer reaches `unreachable` (a process abort)
  when one side holds a non-IP family. The stub, recursive and UDP transport
  receive paths compare the `recvfrom` source against the server address; a
  datagram whose source the kernel does not report left that buffer
  unwritten and crashed the caller (SONNY-6447). `eql` is now total:
  different families, including IPv4 against its IPv4-mapped IPv6 form, are
  unequal, and any non-IP family is unequal to everything. The receive
  buffers start zeroed, so an unreported source reads as `AF_UNSPEC` and the
  datagram is discarded as spurious.

## [0.1.30] - 2026-12-14

### Changed

- Converge on otel v0.1.31, carrying tls v0.1.29 and grpc-zig v0.1.17, alongside fips v0.1.4 (SONNY-6477).

## [0.1.29] - 2026-11-17

### Changed

- cli v0.1.14 -> v0.1.15, config v0.1.18 -> v0.1.19 and otel v0.1.28 -> v0.1.30, whose tree (slog, json, config, yaml, metrics, tls, grpc-zig v0.1.16) is on thread-pool v0.2.11, so this library and its consumers resolve a single otel and thread-pool (SONNY-6630).

## [0.1.20] - 2026-09-15

### Changed

- Converge grpc_zig v0.1.10 (GAP-0838 diamond sync).

## [0.1.19] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5, config v0.1.13 (GAP-0838 diamond sync).

## [0.1.18] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5 (GAP-0838 diamond sync).

## [0.1.0] - 2026-01-24

Initial public release under Apache-2.0 license.

### Added
- Merge request template for standardized contributions
- Issue templates for bug reports, features, and questions

### Changed
- Updated CI catalog components to v1.7.1
- Updated cli dependency to use GitLab archive URL

### Security
- Fixed gitleaks allowlist for test data and implementation details
- Added GitLab native Secret Detection
- Enabled Advanced SAST and Dependency Scanning

### Features

#### Core DNS Library
- RFC 1035 compliant DNS message parsing and encoding
- Complete DNS header, question, and resource record handling
- DNS name compression and decompression support
- Support for 20+ record types: A, AAAA, CNAME, MX, NS, PTR, SOA, TXT, DNAME, SRV, CAA, TLSA, SVCB, HTTPS, DNSKEY, RRSIG, DS, NSEC, NSEC3

#### Phase 1 - Core Recursion
- Full recursive resolution from root servers
- Iterative query support
- Basic stub resolver for forwarding to upstream DNS servers

#### Phase 2 - Production Ready
- DNS over TLS (DoT) transport with pluggable TLS backend (RFC 7858)
- TTL-aware LRU caching with negative caching (RFC 2308)
- Zone transfers with full AXFR/IXFR support (RFC 5936, RFC 1995)
- Cache protection with bailiwick checking and TTL capping (RFC 5452)

#### Phase 3 - DNSSEC Validation
- DNSSEC signature verification (RFC 4033/4034/4035)
- Ed25519 algorithm support
- ECDSA P-256/P-384 algorithm support
- NSEC and NSEC3 authenticated denial of existence (RFC 5155)

#### Phase 4 - Modern Features
- DNS over HTTPS (DoH) with pluggable HTTP backend (RFC 8484)
- DNS over QUIC (DoQ) with pluggable QUIC backend (RFC 9250)
- EDNS Client Subnet for geo-aware DNS queries (RFC 7871)
- DNS Cookies for lightweight transaction security (RFC 7873)
- Cache prefetching for proactive cache refresh before TTL expiration
- QNAME Minimization for privacy-preserving queries (RFC 7816)
- 0x20 Case Randomization for cache poisoning protection

#### CLI Tool (zdig)
- Command-line DNS lookup utility for testing
- Proper integration with Zig CLI library
- Multi-platform support

#### Infrastructure
- EDNS0 support with extended UDP payloads (RFC 6891)
- Cross-platform support: Linux, macOS, Windows
- Zero external dependencies (pure Zig standard library)
- GoReleaser integration for multi-platform release pipeline
- SBOM generation
- DevNW CI Catalog integration

### Fixed
- Windows compatibility for fd_t in tests and connection handling
- Cross-platform stdout handling in zdig
- Zig 0.15 I/O API compatibility

### Changed
- Requires Zig 0.15.1 or later

[Unreleased]: https://gitlab.com/devnw/zig/dns/-/compare/v0.1.0...HEAD
[0.1.0]: https://gitlab.com/devnw/zig/dns/-/releases/v0.1.0
