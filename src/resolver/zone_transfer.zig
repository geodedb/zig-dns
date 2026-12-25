// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! DNS Zone Transfer (AXFR/IXFR)
//!
//! RFC 5936: DNS Zone Transfer Protocol (AXFR)
//! RFC 1995: Incremental Zone Transfer in DNS (IXFR)
//!
//! Zone transfers are used to replicate DNS zone data between servers.
//! - AXFR: Full zone transfer - downloads complete zone
//! - IXFR: Incremental zone transfer - downloads only changes since a serial
//!
//! Key characteristics:
//! - Uses TCP transport (required for large transfers)
//! - Multiple DNS messages for large zones
//! - Transfer bounded by SOA records (starts and ends with SOA)
//! - AXFR returns all records; IXFR returns differences

const std = @import("std");
const parallel = @import("parallel");
const net = @import("net_compat");
const io = @import("transport_io");
const clock = @import("clock");
const random = @import("random");
const tsig = @import("tsig");
const message_mod = @import("message");

// GAP-0877: `std.time.milliTimestamp` does not exist in Zig 0.16.0; the
// previous direct calls only compiled because the transfer paths were not
// analyzed by the unit tests (fixed by the SR-6/SR-7 deadline work and the
// force-reference test). Route through the shared clock shim.
inline fn timeMilli() i64 {
    return clock.milliTimestamp();
}

/// SOA record type value (RFC 1035 Section 3.2.2)
/// Used to identify SOA records in zone transfer boundary detection.
const soa_rtype: u16 = 6;

/// Zone transfer types
pub const TransferType = enum(u16) {
    /// RFC 5936: Full zone transfer
    axfr = 252,
    /// RFC 1995: Incremental zone transfer
    ixfr = 251,
};

/// Zone transfer configuration
pub const ZoneTransferConfig = struct {
    /// Maximum zone size (number of records)
    max_records: usize = 100000,
    /// Maximum number of DNS messages accepted in a single transfer
    /// (GAP-0869). Bounds the AXFR loop against a malicious or broken
    /// server streaming endless empty (ancount=0) messages, which
    /// max_records alone cannot catch.
    max_messages: u32 = 10_000,
    /// Timeout for complete transfer (milliseconds)
    timeout_ms: u32 = 300000, // 5 minutes
    /// TCP receive buffer size
    buffer_size: usize = 65535,
    /// Whether to verify SOA serials
    verify_serial: bool = true,
    /// TSIG key for authenticated transfers (optional)
    tsig_key: ?TsigKey = null,

    // SECURITY: Authentication enforcement options (SEC-001)

    /// If true, zone transfers without TSIG authentication will fail.
    /// SECURITY (SEC-C28): Defaults to true to enforce authenticated zone transfers.
    /// Unauthenticated AXFR/IXFR can expose full zone contents to unauthorized parties.
    /// Set to false explicitly only in trusted networks or testing environments.
    require_auth: bool = true,

    /// If true, log a warning when performing unauthenticated zone transfers.
    /// Default true to alert operators of potential security risks.
    warn_unauthenticated: bool = true,

    /// Optional callback for security warnings.
    /// Called when unauthenticated transfers are attempted (if warn_unauthenticated is true).
    security_warning_callback: ?*const fn ([]const u8) void = null,
};

/// TSIG key for authenticated zone transfers
pub const TsigKey = struct {
    name: []const u8,
    algorithm: []const u8,
    secret: []const u8,

    /// Zero secret bytes before releasing. Uses volatile write to prevent
    /// compiler from optimizing away the zeroing (CWE-244).
    pub fn deinit(self: *TsigKey) void {
        if (self.secret.len > 0) {
            const ptr: [*]volatile u8 = @constCast(@volatileCast(self.secret.ptr));
            for (0..self.secret.len) |i| {
                ptr[i] = 0;
            }
        }
    }
};

/// Represents a DNS resource record in a zone
pub const ZoneRecord = struct {
    /// Record owner name
    name: []const u8,
    /// Record type (A, AAAA, MX, etc.)
    rtype: u16,
    /// Record class (usually IN)
    rclass: u16,
    /// Time-to-live
    ttl: u32,
    /// Record data
    rdata: []const u8,
};

/// Represents an entire DNS zone
pub const Zone = struct {
    allocator: std.mem.Allocator,
    /// Zone apex name
    name: []const u8,
    /// SOA record (zone metadata)
    soa: ?SoaRecord,
    /// All records in the zone
    records: std.ArrayList(ZoneRecord),
    /// Zone serial number (from SOA)
    serial: u32,

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator, name: []const u8) Self {
        return Self{
            .allocator = allocator,
            .name = name,
            .soa = null,
            .records = .empty,
            .serial = 0,
        };
    }

    pub fn deinit(self: *Self) void {
        for (self.records.items) |record| {
            self.allocator.free(record.name);
            self.allocator.free(record.rdata);
        }
        self.records.deinit(self.allocator);
        if (self.soa) |soa| {
            self.allocator.free(soa.mname);
            self.allocator.free(soa.rname);
        }
    }

    pub fn addRecord(self: *Self, record: ZoneRecord) !void {
        const name_copy = try self.allocator.dupe(u8, record.name);
        errdefer self.allocator.free(name_copy);
        const rdata_copy = try self.allocator.dupe(u8, record.rdata);
        errdefer self.allocator.free(rdata_copy);

        try self.records.append(self.allocator, .{
            .name = name_copy,
            .rtype = record.rtype,
            .rclass = record.rclass,
            .ttl = record.ttl,
            .rdata = rdata_copy,
        });
    }

    pub fn recordCount(self: Self) usize {
        return self.records.items.len;
    }
};

/// SOA record data
pub const SoaRecord = struct {
    /// Primary name server
    mname: []const u8,
    /// Responsible person mailbox
    rname: []const u8,
    /// Zone serial number
    serial: u32,
    /// Refresh interval (seconds)
    refresh: u32,
    /// Retry interval (seconds)
    retry: u32,
    /// Expiry time (seconds)
    expire: u32,
    /// Minimum TTL (seconds)
    minimum: u32,
};

/// Zone transfer result
pub const TransferResult = struct {
    /// Whether transfer was successful
    success: bool,
    /// The transferred zone (if successful)
    zone: ?Zone,
    /// Number of records transferred
    record_count: usize,
    /// Number of messages received
    message_count: usize,
    /// Transfer duration in milliseconds
    duration_ms: u64,
    /// Error message (if failed)
    error_message: ?[]const u8,
};

/// IXFR change set
pub const IxfrChangeset = struct {
    /// Starting serial (before changes)
    old_serial: u32,
    /// Ending serial (after changes)
    new_serial: u32,
    /// Records to delete
    deletions: std.ArrayList(ZoneRecord),
    /// Records to add
    additions: std.ArrayList(ZoneRecord),

    const Self = @This();

    pub fn init(_: std.mem.Allocator, old_serial: u32, new_serial: u32) Self {
        return Self{
            .old_serial = old_serial,
            .new_serial = new_serial,
            .deletions = .empty,
            .additions = .empty,
        };
    }

    pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
        for (self.deletions.items) |r| {
            allocator.free(r.name);
            allocator.free(r.rdata);
        }
        self.deletions.deinit(allocator);
        for (self.additions.items) |r| {
            allocator.free(r.name);
            allocator.free(r.rdata);
        }
        self.additions.deinit(allocator);
    }
};

/// Hard cap on the number of AXFR response messages, independent of the
/// per-message and per-record limits, to bound a server that withholds the
/// closing SOA while trickling empty messages (SEC-SR-6).
const max_transfer_messages: usize = 1_000_000;

/// True when the wall-clock transfer budget (config.timeout_ms) is exhausted.
/// The socket RCVTIMEO only bounds a single recv; this bounds the whole
/// transfer so a slow-drip server cannot hang the loop indefinitely (SEC-SR-6).
fn transferDeadlineExceeded(start_ms: i64, now_ms: i64, timeout_ms: u32) bool {
    if (timeout_ms == 0) return false; // 0 == no deadline
    return now_ms - start_ms > @as(i64, timeout_ms);
}

/// Whether `response` continues a transfer without repeating the question.
fn isContinuation(response: []const u8, query: []const u8) bool {
    const r = message_mod.Header.parse(response) catch return false;
    const q = message_mod.Header.parse(query) catch return false;
    return r.qr and r.id == q.id and r.opcode == q.opcode and r.qdcount == 0;
}

/// Whether `record` is the SOA of `zone_name`, with or without a trailing dot.
/// The root zone is "." in both.
fn isZoneSoa(record: ZoneRecord, zone_name: []const u8) bool {
    return record.rtype == soa_rtype and
        std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, record.name, "."), std.mem.trimEnd(u8, zone_name, "."));
}

/// RFC 1982 serial-number comparison: returns true iff `a` is greater than `b`
/// in 32-bit serial arithmetic. Used to reject IXFR serial downgrades (SEC-SR-7).
fn serialGreater(a: u32, b: u32) bool {
    return a != b and (a -% b) < 0x8000_0000;
}

/// Zone Transfer Client
pub const ZoneTransferClient = struct {
    allocator: std.mem.Allocator,
    config: ZoneTransferConfig,

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator, config: ZoneTransferConfig) Self {
        return Self{
            .allocator = allocator,
            .config = config,
        };
    }

    /// Perform AXFR (full zone transfer)
    /// RFC 5936: Returns all records in the zone
    ///
    /// SECURITY: Zone transfers can expose sensitive DNS data. Consider:
    /// - Using TSIG authentication (set tsig_key in config)
    /// - Setting require_auth=true to enforce authentication
    pub fn axfr(self: *Self, zone_name: []const u8, server_addr: []const u8, port: u16) !TransferResult {
        // SECURITY: Check authentication requirements (SEC-001)
        if (self.config.tsig_key == null) {
            if (self.config.require_auth) {
                return TransferResult{
                    .success = false,
                    .zone = null,
                    .record_count = 0,
                    .message_count = 0,
                    .duration_ms = 0,
                    .error_message = "SECURITY: Zone transfer requires authentication but no TSIG key configured",
                };
            }
            if (self.config.warn_unauthenticated) {
                const warning = "SECURITY WARNING: Performing unauthenticated AXFR zone transfer. " ++
                    "Consider configuring TSIG authentication for zone transfers. " ++
                    "Set require_auth=true to enforce authentication. (CWE-306)";
                if (self.config.security_warning_callback) |callback| {
                    callback(warning);
                }
                // Note: In production, this would also log via std.log or similar
            }
        }

        const start_time = timeMilli();

        // Connect via TCP (net_compat + transport_io, like the TCP transport;
        // std.net was removed in Zig 0.16). timeout_ms covers the whole transfer.
        const address = try net.Address.parseIp4(server_addr, port);
        const sock = try net.socket(
            address.any.family,
            std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK,
            std.os.linux.IPPROTO.TCP,
        );
        defer net.close(sock);
        const deadline = io.Deadline.init(self.config.timeout_ms);
        try io.connectWithTimeout(sock, address, try deadline.remaining());

        // Build, TSIG-sign (GAP-0868) and send AXFR query
        const query = try self.buildSignedTransferQuery(zone_name, .axfr);
        defer self.allocator.free(query.message);

        try self.sendTcpMessage(sock, query.message, deadline);

        // Receive, verify and parse responses
        var source = TcpMessageSource{ .client = self, .sock = sock, .deadline = deadline };
        return self.runAxfrTransfer(zone_name, &source, query.message, query.macSlice(), start_time);
    }

    /// Adapts the TCP socket to the generic message source used by
    /// runAxfrTransfer, so the transfer loop can be tested without sockets.
    const TcpMessageSource = struct {
        client: *Self,
        sock: std.posix.socket_t,
        deadline: io.Deadline,

        pub fn next(self: *TcpMessageSource) ![]u8 {
            return self.client.receiveTcpMessage(self.sock, self.deadline);
        }
    };

    /// Reads the messages of one transfer from a source providing
    /// `next() ![]u8` (returned buffers are owned by the reader) and checks
    /// that they belong to it.
    ///
    /// SECURITY (GAP-0868): when a TSIG key is configured, every received
    /// message MUST carry a TSIG RR and verify against the running MAC
    /// chain of RFC 8945 Section 5.3.1 (the request MAC seeds the first
    /// envelope; each envelope's MAC seeds the next). This is stricter
    /// than the RFC, which permits unsigned intermediate envelopes as long
    /// as a later signed envelope covers them; requiring a signature on
    /// every envelope is always safe and matches what modern servers
    /// (e.g. BIND) emit.
    const TransferReader = struct {
        client: *Self,
        query: []const u8,
        start_time: i64,
        verifier: ?tsig.TsigContext,
        // Running MAC chain (RFC 8945 Section 5.3.1), seeded by the
        // request MAC for the first response envelope.
        prior_mac: [tsig.max_mac_length]u8 = undefined,
        prior_mac_len: usize = 0,
        message_count: usize = 0,

        fn init(client: *Self, query: []const u8, request_mac: ?[]const u8, start_time: i64) !TransferReader {
            var reader = TransferReader{
                .client = client,
                .query = query,
                .start_time = start_time,
                .verifier = if (client.config.tsig_key != null) try client.makeTsigContext() else null,
            };
            if (request_mac) |rm| {
                // Bounds guard: a request MAC longer than any supported digest
                // cannot be valid; fail closed instead of overflowing the buffer.
                if (rm.len > tsig.max_mac_length) return error.TsigVerificationFailed;
                @memcpy(reader.prior_mac[0..rm.len], rm);
                reader.prior_mac_len = rm.len;
            }
            // A configured key without a request MAC means the query was not
            // signed; the response chain cannot be verified (fail closed).
            if (reader.verifier != null and reader.prior_mac_len == 0) {
                return error.TsigVerificationFailed;
            }
            return reader;
        }

        /// The records of the next message; release them with freeRecords().
        fn next(self: *TransferReader, source: anytype) ![]ZoneRecord {
            // SEC-SR-6 / GAP-0869: enforce the transfer-wide deadline and a
            // configurable message cap so a server that never sends the
            // closing SOA (e.g. trickling empty ancount=0 messages, which
            // never trip max_records) cannot hang the loop indefinitely.
            if (transferDeadlineExceeded(self.start_time, timeMilli(), self.client.config.timeout_ms)) {
                return error.TransferTimeout;
            }
            if (self.message_count >= self.client.config.max_messages) {
                return error.TooManyMessages;
            }

            const response = try source.next();
            defer self.client.allocator.free(response);
            const first_message = self.message_count == 0;
            self.message_count += 1;

            // SECURITY (GAP-0868): verify the TSIG chain BEFORE trusting
            // any record in the message.
            if (self.verifier) |*ctx| {
                const prior_mac = self.prior_mac[0..self.prior_mac_len];
                const vr_or_err = if (first_message)
                    ctx.verifyResponse(response, prior_mac)
                else
                    ctx.verifySubsequent(response, prior_mac);
                const vr = vr_or_err catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.TsigVerificationFailed,
                };
                if (!vr.valid) return error.TsigVerificationFailed;
                @memcpy(self.prior_mac[0..vr.mac_len], vr.macSlice());
                self.prior_mac_len = vr.mac_len;
            }

            // RFC 5936 Section 2.2.1: every message has the ID of the query, the
            // first one also its question. Later ones may leave the question out.
            if (!message_mod.isReplyTo(response, self.query) and
                (first_message or !isContinuation(response, self.query))) return error.ResponseMismatch;

            return self.client.parseTransferResponse(response);
        }
    };

    fn freeRecords(self: *Self, records: []const ZoneRecord) void {
        for (records) |record| {
            self.allocator.free(record.name);
            self.allocator.free(record.rdata);
        }
        self.allocator.free(records);
    }

    /// Core AXFR receive loop, generic over a message source (see TransferReader).
    fn runAxfrTransfer(
        self: *Self,
        zone_name: []const u8,
        source: anytype,
        query: []const u8,
        request_mac: ?[]const u8,
        start_time: i64,
    ) !TransferResult {
        var zone = Zone.init(self.allocator, zone_name);
        errdefer zone.deinit();

        var reader = try TransferReader.init(self, query, request_mac, start_time);
        var first_soa_seen = false;
        var second_soa_seen = false;

        while (!second_soa_seen) {
            const records = try reader.next(source);
            // Records are deep-copied into the zone by addRecord
            defer self.freeRecords(records);

            if (reader.message_count > max_transfer_messages) {
                zone.deinit();
                return TransferResult{
                    .success = false,
                    .zone = null,
                    .record_count = 0,
                    .message_count = reader.message_count,
                    .duration_ms = @intCast(@max(0, timeMilli() - start_time)),
                    .error_message = "Too many transfer messages",
                };
            }

            for (records) |record| {
                if (!first_soa_seen and !isZoneSoa(record, zone_name)) return error.InvalidResponse;

                // Check for SOA records (transfer boundaries)
                if (record.rtype == soa_rtype) {
                    if (!first_soa_seen) {
                        first_soa_seen = true;
                        zone.soa = try self.parseSoaRdata(record.rdata);
                        zone.serial = zone.soa.?.serial;
                    } else {
                        second_soa_seen = true;
                        break;
                    }
                }

                try zone.addRecord(record);

                if (zone.recordCount() > self.config.max_records) {
                    // Returning a value (not an error) does not fire the
                    // function-level `errdefer zone.deinit()`, so free the
                    // accumulated zone explicitly to avoid a leak, matching the
                    // deadline/message-cap branches above (CWE-401).
                    const count = zone.recordCount();
                    zone.deinit();
                    return TransferResult{
                        .success = false,
                        .zone = null,
                        .record_count = count,
                        .message_count = reader.message_count,
                        .duration_ms = @intCast(@max(0, timeMilli() - start_time)),
                        .error_message = "Zone too large",
                    };
                }
            }
        }

        return TransferResult{
            .success = true,
            .zone = zone,
            .record_count = zone.recordCount(),
            .message_count = reader.message_count,
            .duration_ms = @intCast(@max(0, timeMilli() - start_time)),
            .error_message = null,
        };
    }

    /// Perform IXFR (incremental zone transfer)
    /// RFC 1995: Returns only changes since the specified serial
    ///
    /// SECURITY: Zone transfers can expose sensitive DNS data. Consider:
    /// - Using TSIG authentication (set tsig_key in config)
    /// - Setting require_auth=true to enforce authentication
    pub fn ixfr(self: *Self, zone_name: []const u8, current_serial: u32, server_addr: []const u8, port: u16) !IxfrResult {
        // SECURITY: Check authentication requirements (SEC-001)
        if (self.config.tsig_key == null) {
            if (self.config.require_auth) {
                return IxfrResult{
                    .success = false,
                    .is_full_zone = false,
                    .changeset = null,
                    .new_serial = current_serial,
                    .duration_ms = 0,
                };
            }
            if (self.config.warn_unauthenticated) {
                const warning = "SECURITY WARNING: Performing unauthenticated IXFR zone transfer. " ++
                    "Consider configuring TSIG authentication for zone transfers. " ++
                    "Set require_auth=true to enforce authentication. (CWE-306)";
                if (self.config.security_warning_callback) |callback| {
                    callback(warning);
                }
            }
        }

        const start_time = timeMilli();

        // Connect via TCP (net_compat + transport_io; std.net removed in 0.16).
        const address = try net.Address.parseIp4(server_addr, port);
        const sock = try net.socket(
            address.any.family,
            std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK,
            std.os.linux.IPPROTO.TCP,
        );
        defer net.close(sock);
        const deadline = io.Deadline.init(self.config.timeout_ms);
        try io.connectWithTimeout(sock, address, try deadline.remaining());

        // Build, TSIG-sign (GAP-0868) and send IXFR query with SOA showing
        // our current serial
        const query = blk: {
            const raw = try self.buildIxfrQuery(zone_name, current_serial);
            break :blk try self.signQueryIfConfigured(raw);
        };
        defer self.allocator.free(query.message);

        try self.sendTcpMessage(sock, query.message, deadline);

        // Receive, verify and parse responses
        var source = TcpMessageSource{ .client = self, .sock = sock, .deadline = deadline };
        return self.runIxfrTransfer(zone_name, current_serial, &source, query.message, query.macSlice(), start_time);
    }

    /// Core IXFR receive loop, generic over a message source (see TransferReader).
    ///
    /// RFC 1995 Section 4: the response starts with the current SOA of the
    /// zone. If our version is current, that is all. A SOA with our serial
    /// after it starts a list of changes; anything else is the full zone. Both
    /// end with the current SOA again.
    fn runIxfrTransfer(
        self: *Self,
        zone_name: []const u8,
        current_serial: u32,
        source: anytype,
        query: []const u8,
        request_mac: ?[]const u8,
        start_time: i64,
    ) !IxfrResult {
        var zone = Zone.init(self.allocator, zone_name);
        defer zone.deinit();
        var changes = IxfrChanges{ .allocator = self.allocator };
        defer changes.deinit();

        var reader = try TransferReader.init(self, query, request_mac, start_time);
        var state: enum { start, current_soa, full_zone, deletions, additions, end } = .start;
        // The version the changes read last lead to
        var version = current_serial;
        var is_full_zone = false;
        var record_count: usize = 0;

        while (state != .end) {
            const records = try reader.next(source);
            defer self.freeRecords(records);

            for (records) |record| {
                if (state == .end) break;
                record_count += 1;
                if (record_count > self.config.max_records) return error.TooManyRecords;

                if (record.rtype != soa_rtype) {
                    if (state == .current_soa) {
                        state = .full_zone;
                        is_full_zone = true;
                    }
                    switch (state) {
                        .start => return error.InvalidResponse,
                        .full_zone => try zone.addRecord(record),
                        .deletions => try changes.delete(record),
                        .additions => try changes.add(record),
                        .current_soa, .end => unreachable,
                    }
                    continue;
                }

                if (!isZoneSoa(record, zone_name)) return error.InvalidResponse;
                const serial = (try self.parseSoaRdata(record.rdata)).serial;
                switch (state) {
                    .start => {
                        // SEC-SR-7: a primary must not roll the zone backwards.
                        // The serial we have is fine: we are up to date.
                        if (self.config.verify_serial and serialGreater(current_serial, serial)) {
                            return error.SerialNotAdvanced;
                        }
                        zone.soa = try self.parseSoaRdata(record.rdata);
                        zone.serial = serial;
                        try zone.addRecord(record);
                        state = .current_soa;
                    },
                    .current_soa => if (serial == zone.serial) {
                        // A zone of nothing but the SOA
                        state = .end;
                        is_full_zone = true;
                    } else if (serial == current_serial) {
                        state = .deletions;
                    } else return error.InvalidResponse,
                    .full_zone => {
                        if (serial != zone.serial) return error.InvalidResponse;
                        state = .end;
                    },
                    .deletions => {
                        version = serial;
                        state = .additions;
                    },
                    .additions => {
                        if (serial != version) return error.InvalidResponse;
                        state = if (version == zone.serial) .end else .deletions;
                    },
                    .end => unreachable,
                }
            }

            // Only the SOA, and no newer one than ours: there is nothing to come.
            if (state == .current_soa and !serialGreater(zone.serial, current_serial)) {
                state = .end;
            }
        }

        var result = IxfrResult{
            .success = true,
            .is_full_zone = is_full_zone,
            .changeset = null,
            .new_serial = zone.serial,
            .duration_ms = @intCast(@max(0, timeMilli() - start_time)),
        };
        if (is_full_zone) {
            result.zone = zone;
            zone = Zone.init(self.allocator, zone_name);
        } else {
            result.changeset = try changes.toChangeset(current_serial, zone.serial);
        }
        return result;
    }

    /// A transfer query plus the TSIG MAC needed to verify the response
    /// chain (GAP-0868). mac_len is 0 when no TSIG key is configured.
    pub const SignedQuery = struct {
        message: []u8,
        mac: [tsig.max_mac_length]u8 = [_]u8{0} ** tsig.max_mac_length,
        mac_len: usize = 0,

        pub fn macSlice(self: *const SignedQuery) ?[]const u8 {
            return if (self.mac_len > 0) self.mac[0..self.mac_len] else null;
        }
    };

    /// GAP-0868: construct a TSIG signing/verification context from the
    /// configured transfer key. Fails if the algorithm name is unknown.
    fn makeTsigContext(self: *Self) !tsig.TsigContext {
        const key_cfg = self.config.tsig_key orelse return error.NoTsigKey;
        const algorithm = tsig.Algorithm.fromWireName(key_cfg.algorithm) orelse
            return error.UnsupportedTsigAlgorithm;
        return tsig.TsigContext.init(
            self.allocator,
            tsig.TsigKey.init(key_cfg.name, algorithm, key_cfg.secret),
        );
    }

    /// GAP-0868: TSIG-sign a raw query when a key is configured.
    /// Takes ownership of `raw_query` in all cases.
    fn signQueryIfConfigured(self: *Self, raw_query: []u8) !SignedQuery {
        if (self.config.tsig_key == null) {
            return SignedQuery{ .message = raw_query };
        }
        defer self.allocator.free(raw_query);

        var ctx = try self.makeTsigContext();
        const signed = try ctx.signWithMac(raw_query);

        var query = SignedQuery{ .message = signed.message };
        @memcpy(query.mac[0..signed.mac_len], signed.macSlice());
        query.mac_len = signed.mac_len;
        return query;
    }

    /// Build an AXFR/IXFR query, TSIG-signed when a key is configured
    /// (GAP-0868). The returned MAC seeds response-chain verification.
    fn buildSignedTransferQuery(self: *Self, zone_name: []const u8, transfer_type: TransferType) !SignedQuery {
        const raw = try self.buildTransferQuery(zone_name, transfer_type);
        return self.signQueryIfConfigured(raw);
    }

    /// Build AXFR/IXFR query message
    ///
    /// SECURITY: Requires OS entropy for secure transaction ID generation.
    fn buildTransferQuery(self: *Self, zone_name: []const u8, transfer_type: TransferType) ![]u8 {
        var buffer: std.ArrayList(u8) = .empty;
        errdefer buffer.deinit(self.allocator);

        // Generate random ID (GAP-0851: routed through util/random.zig)
        // SECURITY: Fail-fast if entropy unavailable - predictable IDs enable cache poisoning
        const id = random.systemRandomU16() catch {
            return error.EntropyUnavailable;
        };

        // Header
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, id))); // ID
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // Flags: standard query
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x01 }); // QDCOUNT: 1
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // ANCOUNT: 0
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // NSCOUNT: 0
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // ARCOUNT: 0

        // Question section
        try self.encodeName(&buffer, zone_name);
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intFromEnum(transfer_type))));
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 1))); // IN class

        return buffer.toOwnedSlice(self.allocator);
    }

    /// Build IXFR query with authority section containing our SOA
    ///
    /// SECURITY: Requires OS entropy for secure transaction ID generation.
    fn buildIxfrQuery(self: *Self, zone_name: []const u8, current_serial: u32) ![]u8 {
        var buffer: std.ArrayList(u8) = .empty;
        errdefer buffer.deinit(self.allocator);

        // Generate random ID (GAP-0851: routed through util/random.zig)
        // SECURITY: Fail-fast if entropy unavailable - predictable IDs enable cache poisoning
        const id = random.systemRandomU16() catch {
            return error.EntropyUnavailable;
        };

        // Header (with NSCOUNT=1 for our SOA)
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, id)));
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // Flags
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x01 }); // QDCOUNT: 1
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // ANCOUNT: 0
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x01 }); // NSCOUNT: 1 (our SOA)
        try buffer.appendSlice(self.allocator, &[_]u8{ 0x00, 0x00 }); // ARCOUNT: 0

        // Question section
        try self.encodeName(&buffer, zone_name);
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 251))); // IXFR
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 1))); // IN

        // Authority section with our current SOA
        try self.encodeName(&buffer, zone_name);
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 6))); // SOA
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 1))); // IN
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, 0))); // TTL

        // Minimal SOA RDATA
        const soa_rdata = try self.buildMinimalSoaRdata(zone_name, current_serial);
        defer self.allocator.free(soa_rdata);

        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(soa_rdata.len))));
        try buffer.appendSlice(self.allocator, soa_rdata);

        return buffer.toOwnedSlice(self.allocator);
    }

    fn buildMinimalSoaRdata(self: *Self, zone_name: []const u8, serial: u32) ![]u8 {
        var buffer: std.ArrayList(u8) = .empty;
        errdefer buffer.deinit(self.allocator);

        // MNAME (primary NS) - use zone name as placeholder
        try self.encodeName(&buffer, zone_name);
        // RNAME (admin email)
        try self.encodeName(&buffer, zone_name);
        // Serial
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, serial)));
        // Refresh, Retry, Expire, Minimum (placeholder values)
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, 3600)));
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, 600)));
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, 604800)));
        try buffer.appendSlice(self.allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, 86400)));

        return buffer.toOwnedSlice(self.allocator);
    }

    fn encodeName(self: *Self, buffer: *std.ArrayList(u8), name: []const u8) !void {
        var iter = std.mem.splitScalar(u8, name, '.');
        while (iter.next()) |label| {
            if (label.len == 0) continue;
            // RFC 1035: max label length is 63 octets
            if (label.len > 63) return error.InvalidName;
            try buffer.append(self.allocator, @intCast(label.len));
            try buffer.appendSlice(self.allocator, label);
        }
        try buffer.append(self.allocator, 0); // Root label
    }

    fn sendTcpMessage(_: *Self, sock: std.posix.socket_t, message: []const u8, deadline: io.Deadline) !void {
        // TCP DNS uses 2-byte length prefix; message must fit in u16
        if (message.len > std.math.maxInt(u16)) return error.MessageTooLarge;
        var length_prefix: [2]u8 = undefined;
        std.mem.writeInt(u16, &length_prefix, @intCast(message.len), .big);

        // writeAllWithTimeout ensures all bytes are sent and bounds the write.
        try io.writeAllWithTimeout(sock, &length_prefix, try deadline.remaining());
        try io.writeAllWithTimeout(sock, message, try deadline.remaining());
    }

    fn receiveTcpMessage(self: *Self, sock: std.posix.socket_t, deadline: io.Deadline) ![]u8 {
        // Read exactly 2 bytes for the length prefix. readExactWithTimeout
        // loops internally (a single read may return 1 byte on a slow link)
        // and returns error.ConnectionClosed on EOF (SEC-C33/QH-08).
        var length_buf: [2]u8 = undefined;
        try io.readExactWithTimeout(sock, &length_buf, try deadline.remaining());

        const message_len = std.mem.readInt(u16, &length_buf, .big);
        if (message_len > self.config.buffer_size) {
            return error.MessageTooLarge;
        }

        // Read message
        const message = try self.allocator.alloc(u8, message_len);
        errdefer self.allocator.free(message);

        try io.readExactWithTimeout(sock, message, try deadline.remaining());

        return message;
    }

    fn parseTransferResponse(self: *Self, response: []const u8) ![]ZoneRecord {
        var records: std.ArrayList(ZoneRecord) = .empty;
        errdefer {
            for (records.items) |r| {
                self.allocator.free(r.name);
                self.allocator.free(r.rdata);
            }
            records.deinit(self.allocator);
        }

        if (response.len < 12) return error.InvalidResponse;

        // Parse header
        const qdcount = std.mem.readInt(u16, response[4..6], .big);
        const ancount = std.mem.readInt(u16, response[6..8], .big);

        // Validate qdcount (SEC-NEW-03b): must be 0 or 1
        if (qdcount > 1) return error.InvalidResponse;

        // Skip header and question section
        var offset: usize = 12;

        // Skip question section with bounds checking (SEC-NEW-02b)
        if (qdcount >= 1) {
            while (offset < response.len and response[offset] != 0) {
                if (response[offset] & 0xC0 == 0xC0) {
                    if (offset + 2 > response.len) return error.InvalidResponse;
                    offset += 2;
                    break;
                }
                const label_len = response[offset];
                if (offset + 1 + label_len > response.len) return error.InvalidResponse;
                offset += 1 + label_len;
            }
            if (offset < response.len and response[offset] == 0) offset += 1;
            if (offset + 4 > response.len) return error.InvalidResponse;
            offset += 4; // QTYPE + QCLASS
        }

        // Parse answer records. A message with fewer records than it announces
        // is an error: the transfer would lack them.
        for (0..ancount) |_| {
            const rr = message_mod.ResourceRecord.parse(response, offset) catch return error.InvalidResponse;
            const name = rr.getName(self.allocator, response) catch |err| switch (err) {
                error.OutOfMemory => |e| return e,
                else => return error.InvalidResponse,
            };
            errdefer self.allocator.free(name);
            // The message is freed before the records are used
            const rdata = rr.expandRdata(self.allocator, response, .keep) catch |err| switch (err) {
                error.OutOfMemory => |e| return e,
                error.InvalidRdata => return error.InvalidResponse,
            };
            errdefer self.allocator.free(rdata);

            try records.append(self.allocator, .{
                .name = name,
                .rtype = rr.rtype.toInt(),
                .rclass = rr.class.toInt(),
                .ttl = rr.ttl,
                .rdata = rdata,
            });
            offset += rr.wire_length;
        }

        return records.toOwnedSlice(self.allocator);
    }

    fn parseSoaRdata(self: *Self, rdata: []const u8) !SoaRecord {
        _ = self;
        if (rdata.len < 22) return error.InvalidSoa;

        // Skip MNAME and RNAME (variable length names)
        // For simplicity, just extract the serial which is at a fixed offset from end
        // Serial is at offset after two names, followed by refresh, retry, expire, minimum

        // Find the end of the two names
        var offset: usize = 0;

        // Skip MNAME
        while (offset < rdata.len and rdata[offset] != 0) {
            if (rdata[offset] & 0xC0 == 0xC0) {
                offset += 2;
                break;
            }
            offset += 1 + rdata[offset];
        }
        if (offset < rdata.len and rdata[offset] == 0) offset += 1;

        // Skip RNAME
        while (offset < rdata.len and rdata[offset] != 0) {
            if (rdata[offset] & 0xC0 == 0xC0) {
                offset += 2;
                break;
            }
            offset += 1 + rdata[offset];
        }
        if (offset < rdata.len and rdata[offset] == 0) offset += 1;

        if (offset + 20 > rdata.len) return error.InvalidSoa;

        return SoaRecord{
            .mname = "",
            .rname = "",
            .serial = std.mem.readInt(u32, rdata[offset..][0..4], .big),
            .refresh = std.mem.readInt(u32, rdata[offset + 4 ..][0..4], .big),
            .retry = std.mem.readInt(u32, rdata[offset + 8 ..][0..4], .big),
            .expire = std.mem.readInt(u32, rdata[offset + 12 ..][0..4], .big),
            .minimum = std.mem.readInt(u32, rdata[offset + 16 ..][0..4], .big),
        };
    }
};

/// Collects the changes of an IXFR. The versions in between are left out: a
/// record that one step adds and a later one deletes is not in the result, so
/// the caller can delete first and then add.
const IxfrChanges = struct {
    allocator: std.mem.Allocator,
    deletions: std.ArrayList(ZoneRecord) = .empty,
    additions: std.ArrayHashMapUnmanaged(ZoneRecord, void, SameRecord, true) = .empty,

    /// Records are the same if owner, type, class and data are.
    const SameRecord = struct {
        pub fn hash(_: SameRecord, record: ZoneRecord) u32 {
            // fips-exempt: non-security — hashmap key, not a crypto op
            var hasher = std.hash.Wyhash.init(0);
            for (record.name) |c| hasher.update(&.{std.ascii.toLower(c)});
            hasher.update(std.mem.asBytes(&record.rtype));
            hasher.update(record.rdata);
            return @truncate(hasher.final());
        }

        pub fn eql(_: SameRecord, a: ZoneRecord, b: ZoneRecord, _: usize) bool {
            return a.rtype == b.rtype and a.rclass == b.rclass and
                std.ascii.eqlIgnoreCase(a.name, b.name) and std.mem.eql(u8, a.rdata, b.rdata);
        }
    };

    fn deinit(self: *IxfrChanges) void {
        for (self.deletions.items) |record| self.free(record);
        self.deletions.deinit(self.allocator);
        for (self.additions.keys()) |record| self.free(record);
        self.additions.deinit(self.allocator);
    }

    fn free(self: *IxfrChanges, record: ZoneRecord) void {
        self.allocator.free(record.name);
        self.allocator.free(record.rdata);
    }

    fn copy(self: *IxfrChanges, record: ZoneRecord) !ZoneRecord {
        var result = record;
        result.name = try self.allocator.dupe(u8, record.name);
        errdefer self.allocator.free(result.name);
        result.rdata = try self.allocator.dupe(u8, record.rdata);
        return result;
    }

    fn delete(self: *IxfrChanges, record: ZoneRecord) !void {
        if (self.additions.fetchSwapRemove(record)) |added| return self.free(added.key);
        const own = try self.copy(record);
        errdefer self.free(own);
        try self.deletions.append(self.allocator, own);
    }

    fn add(self: *IxfrChanges, record: ZoneRecord) !void {
        const own = try self.copy(record);
        errdefer self.free(own);
        const entry = try self.additions.getOrPut(self.allocator, own);
        if (entry.found_existing) {
            self.free(own);
            entry.key_ptr.ttl = record.ttl;
        }
    }

    fn toChangeset(self: *IxfrChanges, old_serial: u32, new_serial: u32) !IxfrChangeset {
        var changeset = IxfrChangeset.init(self.allocator, old_serial, new_serial);
        try changeset.additions.appendSlice(self.allocator, self.additions.keys());
        self.additions.clearRetainingCapacity();
        changeset.deletions = self.deletions;
        self.deletions = .empty;
        return changeset;
    }
};

/// IXFR result
pub const IxfrResult = struct {
    success: bool,
    /// True if server responded with full AXFR instead of incremental
    is_full_zone: bool,
    /// Incremental changes (if not full zone)
    changeset: ?IxfrChangeset,
    /// New serial after applying changes
    new_serial: u32,
    /// Transfer duration in milliseconds
    duration_ms: u64,
    /// All records of the zone (if full zone)
    zone: ?Zone = null,

    pub fn deinit(self: *IxfrResult, allocator: std.mem.Allocator) void {
        if (self.changeset) |*changeset| changeset.deinit(allocator);
        if (self.zone) |*zone| zone.deinit();
        self.changeset = null;
        self.zone = null;
    }
};

// ============================================================================
// Parallel Zone Record Parsing Integration
// ============================================================================

/// Parse raw wire-format zone records in parallel using the thread pool.
///
/// For large zone transfers (AXFR/IXFR) with 64+ records, this dispatches
/// parsing work across multiple threads. Below the threshold, records are
/// parsed sequentially.
///
/// Each raw_record slice should be a standalone wire-format resource record.
pub fn parseRecordsParallel(
    allocator: std.mem.Allocator,
    raw_records: []const []const u8,
    results: []parallel.ParsedRecord,
) void {
    parallel.parallelZoneRecordParse(allocator, raw_records, results);
}

test "axfr/ixfr type-check (Zig 0.16 dormant-breakage guard)" {
    // axfr() and ixfr() do real TCP I/O so they are not exercised directly by
    // unit tests, which means Zig never semantically analyzes their bodies.
    // Reference them so a removed-std-API (e.g. std.time.milliTimestamp) or
    // other breakage in those public entry points fails the build instead of
    // hiding until a consumer wires up zone transfer (Q-NEW-1).
    _ = &ZoneTransferClient.axfr;
    _ = &ZoneTransferClient.ixfr;
    // parseRecordsParallel is public API but unreferenced, so its
    // `@import("parallel")` was also a dormant-compile landmine (QC-1).
    _ = &parseRecordsParallel;
}

test "Zone basic operations" {
    const allocator = std.testing.allocator;

    var zone = Zone.init(allocator, "example.com");
    defer zone.deinit();

    try zone.addRecord(.{
        .name = "www.example.com",
        .rtype = 1, // A
        .rclass = 1, // IN
        .ttl = 300,
        .rdata = &[_]u8{ 192, 168, 1, 1 },
    });

    try std.testing.expectEqual(@as(usize, 1), zone.recordCount());
}

test "ZoneTransferConfig defaults" {
    const config = ZoneTransferConfig{};
    try std.testing.expectEqual(@as(usize, 100000), config.max_records);
    try std.testing.expectEqual(@as(u32, 300000), config.timeout_ms);
    try std.testing.expect(config.verify_serial);
    // Security defaults (SEC-C28)
    try std.testing.expect(config.require_auth); // Default true to enforce authentication
    try std.testing.expect(config.warn_unauthenticated); // Default true for security
    try std.testing.expect(config.tsig_key == null);
}

test "ZoneTransferConfig authentication enforcement" {
    // Test that require_auth can be configured
    const strict_config = ZoneTransferConfig{
        .require_auth = true,
        .warn_unauthenticated = true,
    };
    try std.testing.expect(strict_config.require_auth);
    try std.testing.expect(strict_config.tsig_key == null);

    // Test with TSIG key configured
    const auth_config = ZoneTransferConfig{
        .tsig_key = TsigKey{
            .name = "transfer-key",
            .algorithm = "hmac-sha256",
            .secret = "test-key-material",
        },
        .require_auth = true,
    };
    try std.testing.expect(auth_config.tsig_key != null);
}

test "IxfrChangeset basic" {
    const allocator = std.testing.allocator;

    var changeset = IxfrChangeset.init(allocator, 100, 101);
    defer changeset.deinit(allocator);

    try std.testing.expectEqual(@as(u32, 100), changeset.old_serial);
    try std.testing.expectEqual(@as(u32, 101), changeset.new_serial);
}

test "TransferType values" {
    try std.testing.expectEqual(@as(u16, 252), @intFromEnum(TransferType.axfr));
    try std.testing.expectEqual(@as(u16, 251), @intFromEnum(TransferType.ixfr));
}

test "SEC-C28: default config requires authentication" {
    // Verify that the default ZoneTransferConfig enforces authentication.
    // This prevents accidental exposure of zone data over unauthenticated AXFR/IXFR.
    const config = ZoneTransferConfig{};
    try std.testing.expect(config.require_auth);
    try std.testing.expect(config.tsig_key == null);
    // With no TSIG key and require_auth=true, transfers should be blocked.
    // This is verified by the axfr/ixfr methods checking require_auth first.
}

test "SEC-C28: explicit opt-out for unauthenticated transfers" {
    // Verify that callers can explicitly disable auth for testing/trusted networks.
    const config = ZoneTransferConfig{
        .require_auth = false,
    };
    try std.testing.expect(!config.require_auth);
}

test "SEC-NEW-02b: parseTransferResponse rejects truncated question section" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    // Build a minimal DNS header with qdcount=1 but truncated question data.
    // 12-byte header + 1 byte label length claiming 200 bytes but only 2 bytes present.
    var response: [15]u8 = undefined;
    @memset(&response, 0);
    // qdcount = 1
    std.mem.writeInt(u16, response[4..6], 1, .big);
    // ancount = 0
    std.mem.writeInt(u16, response[6..8], 0, .big);
    // Label length byte claiming 200 bytes, but only 2 bytes left in response
    response[12] = 200;
    response[13] = 0x41; // 'A'
    response[14] = 0x42; // 'B'

    const result = client.parseTransferResponse(&response);
    try std.testing.expectError(error.InvalidResponse, result);
}

test "SEC-NEW-02b: parseTransferResponse rejects truncated compression pointer" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    // 12-byte header + compression pointer (0xC0 xx) but only 1 byte for pointer
    var response: [13]u8 = undefined;
    @memset(&response, 0);
    std.mem.writeInt(u16, response[4..6], 1, .big); // qdcount = 1
    response[12] = 0xC0; // Compression pointer start, but no second byte

    const result = client.parseTransferResponse(&response);
    try std.testing.expectError(error.InvalidResponse, result);
}

test "SEC-NEW-02b: parseTransferResponse rejects truncated QTYPE+QCLASS" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    // 12-byte header + root label (0x00) but no QTYPE/QCLASS bytes
    var response: [13]u8 = undefined;
    @memset(&response, 0);
    std.mem.writeInt(u16, response[4..6], 1, .big); // qdcount = 1
    response[12] = 0; // Root label

    const result = client.parseTransferResponse(&response);
    try std.testing.expectError(error.InvalidResponse, result);
}

test "SEC-NEW-03b: parseTransferResponse rejects qdcount > 1" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    // DNS header with qdcount = 2 (invalid for transfer response)
    var response: [12]u8 = undefined;
    @memset(&response, 0);
    std.mem.writeInt(u16, response[4..6], 2, .big); // qdcount = 2

    const result = client.parseTransferResponse(&response);
    try std.testing.expectError(error.InvalidResponse, result);
}

test "SEC-NEW-03b: parseTransferResponse accepts qdcount 0" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    // DNS header with qdcount=0, ancount=0 -- valid empty response
    var response: [12]u8 = undefined;
    @memset(&response, 0);
    // qdcount = 0, ancount = 0

    const records = try client.parseTransferResponse(&response);
    defer allocator.free(records);
    try std.testing.expectEqual(@as(usize, 0), records.len);
}

test "SEC-SR-6: transferDeadlineExceeded enforces a wall-clock budget" {
    // Within budget.
    try std.testing.expect(!transferDeadlineExceeded(1000, 1500, 1000));
    // Exactly at the budget is not yet exceeded.
    try std.testing.expect(!transferDeadlineExceeded(1000, 2000, 1000));
    // Past the budget.
    try std.testing.expect(transferDeadlineExceeded(1000, 2001, 1000));
    // 0 means "no deadline" and never trips, even far in the future.
    try std.testing.expect(!transferDeadlineExceeded(1000, 9_000_000, 0));
}

test "SEC-SR-7: serialGreater follows RFC 1982 arithmetic" {
    try std.testing.expect(serialGreater(101, 100));
    try std.testing.expect(!serialGreater(100, 100)); // equal is not greater
    try std.testing.expect(!serialGreater(100, 101)); // older is not greater
    // Wraparound: 0 is "greater than" 0xFFFFFFFF (just wrapped).
    try std.testing.expect(serialGreater(0, 0xFFFF_FFFF));
    try std.testing.expect(!serialGreater(0xFFFF_FFFF, 0));
}

test "SEC-SR-9: parseTransferResponse does not leak record name on truncation" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    // Header: qdcount=0, ancount=1
    const header = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    // A parseable 12-byte name (label "aaaaaaaaaa" + root)...
    const name = [_]u8{ 10, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 0 };
    // ...followed by fewer than 10 bytes, so the RR header is truncated and
    // parsing stops after the name.
    const response = header ++ name ++ [_]u8{ 0xAA, 0xBB };

    // The testing allocator fails the test if something leaked.
    try std.testing.expectError(error.InvalidResponse, client.parseTransferResponse(&response));
}

test "SEC-SCAN-12: encodeName rejects labels > 63 bytes" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    var buffer: std.ArrayList(u8) = .empty;
    defer buffer.deinit(allocator);

    // Build a name with a 64-byte label (exceeds RFC 1035 max of 63)
    const long_label = "a" ** 64 ++ ".example.com";
    const result = client.encodeName(&buffer, long_label);
    try std.testing.expectError(error.InvalidName, result);
}

test "SEC-SCAN-12: encodeName accepts labels of exactly 63 bytes" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    var buffer: std.ArrayList(u8) = .empty;
    defer buffer.deinit(allocator);

    // 63-byte label is the maximum allowed
    const max_label = "a" ** 63 ++ ".com";
    try client.encodeName(&buffer, max_label);
    // Verify the encoded label length byte is 63
    try std.testing.expectEqual(@as(u8, 63), buffer.items[0]);
}

test "SEC-SCAN-15: TsigKey.deinit zeroes secret bytes" {
    // Allocate a mutable secret so we can verify zeroing
    var secret_buf = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE };

    var key = TsigKey{
        .name = "test-key",
        .algorithm = "hmac-sha256",
        .secret = &secret_buf,
    };

    // Before deinit, secret should be non-zero
    try std.testing.expect(secret_buf[0] != 0 or secret_buf[1] != 0);

    key.deinit();

    // After deinit, all secret bytes should be zeroed
    for (secret_buf) |byte| {
        try std.testing.expectEqual(@as(u8, 0), byte);
    }
}

test "SEC-SCAN-15: TsigKey.deinit handles empty secret" {
    var key = TsigKey{
        .name = "test-key",
        .algorithm = "hmac-sha256",
        .secret = "",
    };
    // Should not panic or crash on empty secret
    key.deinit();
}

// ============================================================================
// GAP-0868 / GAP-0869: TSIG-authenticated transfer tests
// ============================================================================

const test_tsig_secret = "test-transfer-secret-32-bytes!!!";

fn testTransferKey() TsigKey {
    return .{
        .name = "transfer-key.example.com",
        .algorithm = "hmac-sha256",
        .secret = test_tsig_secret,
    };
}

/// TSIG context playing the "server" role in tests (same shared secret).
fn testServerTsigContext(allocator: std.mem.Allocator) tsig.TsigContext {
    return tsig.TsigContext.initNoWarn(
        allocator,
        tsig.TsigKey.init("transfer-key.example.com", .hmac_sha256, test_tsig_secret),
    );
}

const TestRecordKind = enum { soa, a };

/// Minimal SOA RDATA: root mname/rname (1 zero byte each) + 5 u32 fields.
fn testSoaRdata(serial: u32) [22]u8 {
    var rdata: [22]u8 = [_]u8{0} ** 22;
    std.mem.writeInt(u32, rdata[2..6], serial, .big);
    std.mem.writeInt(u32, rdata[6..10], 3600, .big);
    std.mem.writeInt(u32, rdata[10..14], 600, .big);
    std.mem.writeInt(u32, rdata[14..18], 604800, .big);
    std.mem.writeInt(u32, rdata[18..22], 86400, .big);
    return rdata;
}

fn appendTestRecord(
    allocator: std.mem.Allocator,
    buf: *std.ArrayList(u8),
    rtype: u16,
    rdata: []const u8,
) !void {
    // Owner name: example.com
    try buf.appendSlice(allocator, &[_]u8{ 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 });
    try buf.appendSlice(allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, rtype)));
    try buf.appendSlice(allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, 1))); // IN
    try buf.appendSlice(allocator, &std.mem.toBytes(std.mem.nativeToBig(u32, 300))); // TTL
    try buf.appendSlice(allocator, &std.mem.toBytes(std.mem.nativeToBig(u16, @as(u16, @intCast(rdata.len)))));
    try buf.appendSlice(allocator, rdata);
}

/// AXFR query for example.com with ID 0x1234.
const test_axfr_query = "\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\xfc\x00\x01";

/// Build an unsigned AXFR response message containing the given records
/// in the answer section.
fn buildTestAxfrMessage(allocator: std.mem.Allocator, kinds: []const TestRecordKind) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.appendSlice(allocator, test_axfr_query);
    buf.items[2] = 0x84; // QR, AA
    buf.items[7] = @intCast(kinds.len); // ANCOUNT

    const soa = testSoaRdata(2026061201);
    for (kinds) |kind| {
        switch (kind) {
            .soa => try appendTestRecord(allocator, &buf, soa_rtype, &soa),
            .a => try appendTestRecord(allocator, &buf, 1, &[_]u8{ 192, 0, 2, 1 }),
        }
    }

    return buf.toOwnedSlice(allocator);
}

/// Mock message source feeding pre-built messages into the transfer loop.
const MockMessageSource = struct {
    allocator: std.mem.Allocator,
    messages: []const []const u8,
    index: usize = 0,

    pub fn next(self: *MockMessageSource) ![]u8 {
        if (self.index >= self.messages.len) return error.ConnectionClosed;
        const msg = try self.allocator.dupe(u8, self.messages[self.index]);
        self.index += 1;
        return msg;
    }
};

test "GAP-0868: AXFR query is TSIG-signed when key configured" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .tsig_key = testTransferKey() });

    const query = try client.buildSignedTransferQuery("example.com", .axfr);
    defer allocator.free(query.message);

    // The TSIG RR must be present in the additional section (ARCOUNT = 1).
    const arcount = std.mem.readInt(u16, query.message[10..12], .big);
    try std.testing.expectEqual(@as(u16, 1), arcount);
    try std.testing.expect(query.mac_len > 0);

    // The query must verify under the shared key (request-style MAC).
    var server_ctx = testServerTsigContext(allocator);
    const vr = try server_ctx.verify(query.message);
    try std.testing.expect(vr.valid);
}

test "GAP-0868: AXFR query stays unsigned when no key configured" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    const query = try client.buildSignedTransferQuery("example.com", .axfr);
    defer allocator.free(query.message);

    const arcount = std.mem.readInt(u16, query.message[10..12], .big);
    try std.testing.expectEqual(@as(u16, 0), arcount);
    try std.testing.expectEqual(@as(usize, 0), query.mac_len);
}

test "GAP-0868: response without TSIG rejected when key configured" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .tsig_key = testTransferKey() });

    const msg = try buildTestAxfrMessage(allocator, &.{ .soa, .a, .soa });
    defer allocator.free(msg);

    var source = MockMessageSource{ .allocator = allocator, .messages = &.{msg} };
    const request_mac = [_]u8{0xAB} ** 32;
    const result = client.runAxfrTransfer("example.com", &source, test_axfr_query, &request_mac, timeMilli());
    try std.testing.expectError(error.TsigVerificationFailed, result);
}

test "GAP-0868: tampered record after valid TSIG rejected" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .tsig_key = testTransferKey() });

    const query = try client.buildSignedTransferQuery("example.com", .axfr);
    defer allocator.free(query.message);

    const raw = try buildTestAxfrMessage(allocator, &.{ .soa, .a, .soa });
    defer allocator.free(raw);

    var server_ctx = testServerTsigContext(allocator);
    const signed = try server_ctx.signResponse(raw, query.macSlice().?);
    defer allocator.free(signed.message);

    // Flip a byte inside the first answer record's RDATA (after the
    // 12-byte header + 17-byte question + 13-byte owner name + 10 bytes of
    // fixed RR fields).
    signed.message[12 + 17 + 13 + 10 + 2] ^= 0xFF;

    var source = MockMessageSource{ .allocator = allocator, .messages = &.{signed.message} };
    const result = client.runAxfrTransfer("example.com", &source, test_axfr_query, query.macSlice(), timeMilli());
    try std.testing.expectError(error.TsigVerificationFailed, result);
}

test "GAP-0868: correctly signed multi-message AXFR verifies" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .tsig_key = testTransferKey() });

    const query = try client.buildSignedTransferQuery("example.com", .axfr);
    defer allocator.free(query.message);

    const raw1 = try buildTestAxfrMessage(allocator, &.{ .soa, .a });
    defer allocator.free(raw1);
    const raw2 = try buildTestAxfrMessage(allocator, &.{ .a, .soa });
    defer allocator.free(raw2);

    var server_ctx = testServerTsigContext(allocator);
    // First envelope: full response MAC seeded by the request MAC.
    const s1 = try server_ctx.signResponse(raw1, query.macSlice().?);
    defer allocator.free(s1.message);
    // Second envelope: chained MAC seeded by the first envelope's MAC.
    const s2 = try server_ctx.signSubsequent(raw2, s1.macSlice());
    defer allocator.free(s2.message);

    var source = MockMessageSource{
        .allocator = allocator,
        .messages = &.{ s1.message, s2.message },
    };
    const result = try client.runAxfrTransfer("example.com", &source, test_axfr_query, query.macSlice(), timeMilli());
    try std.testing.expect(result.success);
    try std.testing.expectEqual(@as(usize, 2), result.message_count);
    // SOA + A from message 1, A from message 2 (terminal SOA not stored).
    try std.testing.expectEqual(@as(usize, 3), result.record_count);

    var zone = result.zone.?;
    defer zone.deinit();
    try std.testing.expectEqual(@as(u32, 2026061201), zone.serial);
}

test "GAP-0868: multi-message AXFR with broken MAC chain rejected" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .tsig_key = testTransferKey() });

    const query = try client.buildSignedTransferQuery("example.com", .axfr);
    defer allocator.free(query.message);

    const raw1 = try buildTestAxfrMessage(allocator, &.{ .soa, .a });
    defer allocator.free(raw1);
    const raw2 = try buildTestAxfrMessage(allocator, &.{ .a, .soa });
    defer allocator.free(raw2);

    var server_ctx = testServerTsigContext(allocator);
    const s1 = try server_ctx.signResponse(raw1, query.macSlice().?);
    defer allocator.free(s1.message);
    // Chain the second envelope on the REQUEST MAC instead of s1's MAC --
    // this breaks the RFC 8945 Section 5.3.1 running-MAC chain.
    const s2 = try server_ctx.signSubsequent(raw2, query.macSlice().?);
    defer allocator.free(s2.message);

    var source = MockMessageSource{
        .allocator = allocator,
        .messages = &.{ s1.message, s2.message },
    };
    const result = client.runAxfrTransfer("example.com", &source, test_axfr_query, query.macSlice(), timeMilli());
    try std.testing.expectError(error.TsigVerificationFailed, result);
}

/// Mock source yielding an endless stream of empty (question-only) DNS
/// messages, simulating a malicious or broken server that never sends
/// the terminating SOA (GAP-0869).
const EndlessEmptySource = struct {
    allocator: std.mem.Allocator,

    pub fn next(self: *EndlessEmptySource) ![]u8 {
        // The question with ancount=0 -- a valid empty response.
        const msg = try self.allocator.dupe(u8, test_axfr_query);
        msg[2] = 0x84; // QR, AA
        return msg;
    }
};

test "GAP-0869: endless empty messages bounded by max_messages" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{
        .require_auth = false,
        .max_messages = 5,
    });

    var source = EndlessEmptySource{ .allocator = allocator };
    const result = client.runAxfrTransfer("example.com", &source, test_axfr_query, null, timeMilli());
    try std.testing.expectError(error.TooManyMessages, result);
}

test "GAP-0869: wall-clock deadline bounds the transfer loop" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{
        .require_auth = false,
        .timeout_ms = 1000,
    });

    var source = EndlessEmptySource{ .allocator = allocator };
    // Pretend the transfer started 10 seconds ago: the 1s deadline is
    // already breached, so the loop must abort instead of spinning.
    const result = client.runAxfrTransfer("example.com", &source, test_axfr_query, null, timeMilli() - 10_000);
    try std.testing.expectError(error.TransferTimeout, result);
}

test "GAP-0869: ZoneTransferConfig max_messages default" {
    const config = ZoneTransferConfig{};
    try std.testing.expectEqual(@as(u32, 10_000), config.max_messages);
}

test "GAP-0868: unauthenticated transfer loop still works when auth disabled" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .require_auth = false });

    const msg = try buildTestAxfrMessage(allocator, &.{ .soa, .a, .soa });
    defer allocator.free(msg);

    var source = MockMessageSource{ .allocator = allocator, .messages = &.{msg} };
    const result = try client.runAxfrTransfer("example.com", &source, test_axfr_query, null, timeMilli());
    try std.testing.expect(result.success);
    try std.testing.expectEqual(@as(usize, 2), result.record_count);

    var zone = result.zone.?;
    defer zone.deinit();
}

const TestReply = net.TestServer.Reply;
// Records with the owner written out, so they are valid without a question.
const test_owner = "\x07example\x03com\x00";
const test_soa = "\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x16" ++ &testSoaRdata(7);
const test_a = "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
const test_zone_records = test_owner ++ test_soa ++ test_owner ++ test_a ++ test_owner ++ test_soa;
const test_client_config = ZoneTransferConfig{
    .require_auth = false,
    .warn_unauthenticated = false,
    .timeout_ms = 5000,
};

/// Replies that are not the start of a transfer of example.com: one changed
/// byte in the ID, QR bit, name or type; no question; first record not a SOA;
/// SOA of another zone.
const test_bad_first_replies = [_]TestReply{
    .{ .at = 1, .xor = 1, .ancount = 3, .records = test_zone_records },
    .{ .at = 2, .xor = 0x80, .ancount = 3, .records = test_zone_records },
    .{ .at = 13, .xor = 1, .ancount = 3, .records = test_zone_records },
    .{ .at = 26, .xor = 2, .ancount = 3, .records = test_zone_records },
    .{ .question = false, .ancount = 3, .records = test_zone_records },
    .{ .ancount = 4, .records = test_owner ++ test_a ++ test_zone_records },
    .{ .ancount = 3, .records = "\x07example\x03net\x00" ++ test_soa ++ test_owner ++ test_a ++ test_owner ++ test_soa },
};

fn testAxfr(replies: []const TestReply) !TransferResult {
    var server: net.TestServer = undefined;
    try server.start(std.posix.SOCK.STREAM, replies);
    defer server.stop();
    var client = ZoneTransferClient.init(std.testing.allocator, test_client_config);
    return client.axfr("example.com", "127.0.0.1", server.address.getPort());
}

fn testIxfr(replies: []const TestReply) !IxfrResult {
    var server: net.TestServer = undefined;
    try server.start(std.posix.SOCK.STREAM, replies);
    defer server.stop();
    var client = ZoneTransferClient.init(std.testing.allocator, test_client_config);
    return client.ixfr("example.com", 7, "127.0.0.1", server.address.getPort());
}

test "SONNY-8428: AXFR accepts only messages that belong to the transfer" {
    // Later messages may leave out the question (RFC 5936 Section 2.2.1).
    // The first one here repeats the name with other letter case.
    {
        const result = try testAxfr(&.{
            .{ .at = 13, .xor = 0x20, .ancount = 2, .records = "\x07EXAMPLE\x03com\x00" ++ test_soa ++ test_owner ++ test_a },
            .{ .ancount = 1, .records = test_owner ++ test_a },
            .{ .question = false, .ancount = 1, .records = test_owner ++ test_soa },
        });
        var zone = result.zone.?;
        defer zone.deinit();
        try std.testing.expectEqual(@as(usize, 3), result.record_count);
        try std.testing.expectEqual(@as(u32, 7), zone.serial);
    }

    const first = TestReply{ .ancount = 2, .records = test_owner ++ test_soa ++ test_owner ++ test_a };
    const last = test_owner ++ test_soa;
    var cases: [test_bad_first_replies.len + 4][2]TestReply = undefined;
    for (test_bad_first_replies, cases[0..test_bad_first_replies.len]) |bad, *case| case.* = .{ bad, .{} };
    // Good first message, then changed ID, QR bit, name; changed ID without question.
    cases[test_bad_first_replies.len..].* = .{
        .{ first, .{ .at = 1, .xor = 1, .ancount = 1, .records = last } },
        .{ first, .{ .at = 2, .xor = 0x80, .ancount = 1, .records = last } },
        .{ first, .{ .at = 13, .xor = 1, .ancount = 1, .records = last } },
        .{ first, .{ .at = 1, .xor = 1, .question = false, .ancount = 1, .records = last } },
    };
    for (&cases, 0..) |*case, i| {
        if (testAxfr(case)) |result| {
            var zone = result.zone.?;
            zone.deinit();
            std.debug.print("AXFR case {d} was accepted\n", .{i});
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expect(err == error.ResponseMismatch or err == error.InvalidResponse);
    }
}

test "SONNY-8428: IXFR accepts only a reply that belongs to the transfer" {
    {
        const result = try testIxfr(&.{.{ .ancount = 1, .records = test_owner ++ test_soa }});
        var changeset = result.changeset.?;
        defer changeset.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u32, 7), result.new_serial);
    }
    for (&test_bad_first_replies, 0..) |*bad, i| {
        if (testIxfr(bad[0..1])) |result| {
            if (result.changeset) |c| {
                var changeset = c;
                changeset.deinit(std.testing.allocator);
            }
            std.debug.print("IXFR case {d} was accepted\n", .{i});
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expect(err == error.ResponseMismatch or err == error.InvalidResponse);
    }
}

test "SONNY-8428: isZoneSoa compares names without a trailing dot, also for the root zone" {
    const soa = struct {
        fn of(name: []const u8) ZoneRecord {
            return .{ .name = name, .rtype = soa_rtype, .rclass = 1, .ttl = 60, .rdata = "" };
        }
    }.of;
    for ([_][2][]const u8{ .{ ".", "." }, .{ ".", "" }, .{ "example.com", "Example.com." } }) |pair| {
        try std.testing.expect(isZoneSoa(soa(pair[0]), pair[1]));
    }
    try std.testing.expect(!isZoneSoa(soa("."), "example.com"));
    try std.testing.expect(!isZoneSoa(soa("example.com"), "."));
}

fn testSoaRecord(comptime serial: u32) []const u8 {
    return comptime test_owner ++ "\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x16" ++ &testSoaRdata(serial);
}

/// The outcome of an IXFR from serial 7, without the records.
const TestIxfrOutcome = struct { full: bool, serial: u32, zone: usize = 0, deleted: usize = 0, added: usize = 0 };

fn testIxfrOutcome(replies: []const TestReply) !TestIxfrOutcome {
    var result = try testIxfr(replies);
    defer result.deinit(std.testing.allocator);
    try std.testing.expect(result.success);
    try std.testing.expect(result.is_full_zone == (result.zone != null) and result.is_full_zone == (result.changeset == null));
    return .{
        .full = result.is_full_zone,
        .serial = result.new_serial,
        .zone = if (result.zone) |zone| zone.recordCount() else 0,
        .deleted = if (result.changeset) |changeset| changeset.deletions.items.len else 0,
        .added = if (result.changeset) |changeset| changeset.additions.items.len else 0,
    };
}

test "SONNY-8428: IXFR reads the whole response and tells its forms apart" {
    const a = test_owner ++ test_a;
    const b, const c, const d = .{ a[0 .. a.len - 1] ++ "\x02", a[0 .. a.len - 1] ++ "\x03", a[0 .. a.len - 1] ++ "\x04" };
    const soa5 = comptime testSoaRecord(5);
    const soa7 = comptime testSoaRecord(7);
    const soa8 = comptime testSoaRecord(8);
    const soa9 = comptime testSoaRecord(9);

    // Changes in one step and in two, over several messages
    try std.testing.expectEqual(TestIxfrOutcome{ .full = false, .serial = 9, .deleted = 1, .added = 2 }, try testIxfrOutcome(&.{
        .{ .ancount = 3, .records = soa9 ++ soa7 ++ a },
        .{ .ancount = 4, .records = soa9 ++ b ++ c ++ soa9 },
    }));
    try std.testing.expectEqual(TestIxfrOutcome{ .full = false, .serial = 9, .deleted = 2, .added = 2 }, try testIxfrOutcome(&.{
        .{ .ancount = 1, .records = soa9 },
        // c is there only in the version in between.
        .{ .ancount = 8, .records = soa7 ++ a ++ b ++ soa8 ++ c ++ d ++ soa8 ++ c },
        .{ .question = false, .ancount = 3, .records = soa9 ++ a ++ soa9 },
    }));
    // Many changes are still changes, and a small zone is a zone.
    try std.testing.expectEqual(TestIxfrOutcome{ .full = false, .serial = 9, .deleted = 10, .added = 1 }, try testIxfrOutcome(&.{
        .{ .ancount = 15, .records = soa9 ++ soa7 ++ a ** 10 ++ soa9 ++ a ++ soa9 },
    }));
    try std.testing.expectEqual(TestIxfrOutcome{ .full = true, .serial = 9, .zone = 2 }, try testIxfrOutcome(&.{
        .{ .ancount = 3, .records = soa9 ++ a ++ soa9 },
    }));
    try std.testing.expectEqual(TestIxfrOutcome{ .full = true, .serial = 9, .zone = 1 }, try testIxfrOutcome(&.{
        .{ .ancount = 2, .records = soa9 ++ soa9 },
    }));
    try std.testing.expectEqual(TestIxfrOutcome{ .full = false, .serial = 7 }, try testIxfrOutcome(&.{
        .{ .ancount = 1, .records = soa7 },
    }));

    for ([_]struct { anyerror, []const TestReply }{
        // An older zone, whatever the form and size of the reply
        .{ error.SerialNotAdvanced, &.{.{ .ancount = 14, .records = soa5 ++ a ** 12 ++ soa5 }} },
        .{ error.SerialNotAdvanced, &.{.{ .ancount = 1, .records = soa5 }} },
        // Changes to another version than ours, and versions without connection
        .{ error.InvalidResponse, &.{.{ .ancount = 4, .records = soa9 ++ soa8 ++ soa9 ++ soa9 }} },
        .{ error.InvalidResponse, &.{.{ .ancount = 6, .records = soa9 ++ soa7 ++ soa8 ++ soa7 ++ soa9 ++ soa9 }} },
        // The end is missing
        .{ error.ConnectionClosed, &.{.{ .ancount = 3, .records = soa9 ++ soa7 ++ a }} },
        .{ error.ConnectionClosed, &.{.{ .ancount = 2, .records = soa9 ++ a }} },
    }) |case| {
        const expected, const replies = case;
        try std.testing.expectError(expected, testIxfrOutcome(replies));
    }
}

test "SONNY-8428: IXFR verifies the signature of every message" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, .{ .tsig_key = testTransferKey() });
    const query = try client.signQueryIfConfigured(try client.buildIxfrQuery("example.com", 7));
    defer allocator.free(query.message);

    // SOA and address, then address and SOA; the question is in the first only.
    const id = query.message[0..2];
    const a = test_owner ++ test_a;
    const first = try std.mem.concat(allocator, u8, &.{ id, "\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00", query.message[12..29], testSoaRecord(9), a });
    defer allocator.free(first);
    const second = try std.mem.concat(allocator, u8, &.{ id, "\x84\x00\x00\x00\x00\x02\x00\x00\x00\x00", a, testSoaRecord(9) });
    defer allocator.free(second);

    var server_ctx = testServerTsigContext(allocator);
    const signed_first = try server_ctx.signResponse(first, query.macSlice().?);
    defer allocator.free(signed_first.message);
    const signed_second = try server_ctx.signSubsequent(second, signed_first.macSlice());
    defer allocator.free(signed_second.message);

    var good = MockMessageSource{ .allocator = allocator, .messages = &.{ signed_first.message, signed_second.message } };
    var result = try client.runIxfrTransfer("example.com", 7, &good, query.message, query.macSlice(), timeMilli());
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), result.zone.?.recordCount());

    var bad = MockMessageSource{ .allocator = allocator, .messages = &.{ signed_first.message, second } };
    try std.testing.expectError(error.TsigVerificationFailed, client.runIxfrTransfer("example.com", 7, &bad, query.message, query.macSlice(), timeMilli()));
}

test "SONNY-8428: transferred records are complete and need no message" {
    const allocator = std.testing.allocator;
    var client = ZoneTransferClient.init(allocator, test_client_config);

    // MX record: the owner and the exchange "mail" point into the message.
    const message = "\x00\x00\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00" ++ "\x07Example\x03com\x00\x00\xfc\x00\x01" ++
        "\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x09\x00\x0a\x04mail\xc0\x0c";
    {
        const records = try client.parseTransferResponse(message);
        defer client.freeRecords(records);
        try std.testing.expectEqual(@as(usize, 1), records.len);
        try std.testing.expectEqualStrings("\x00\x0a\x04mail\x07Example\x03com\x00", records[0].rdata);
    }
    // Cut off anywhere in the record, or without it
    for (29..message.len) |len| {
        try std.testing.expectError(error.InvalidResponse, client.parseTransferResponse(message[0..len]));
    }
}
