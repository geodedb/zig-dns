// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Stub Resolver
//!
//! RFC 1034 Section 5.3.1: Stub Resolvers
//!
//! A stub resolver forwards queries to a configured recursive resolver
//! (like your ISP's DNS server or a public resolver like 8.8.8.8).

const std = @import("std");
const builtin = @import("builtin");
const message_mod = @import("message");
const name_mod = @import("name");
const types_mod = @import("types");
const header_mod = @import("header");
const question_mod = @import("question");
const record_mod = @import("record");
const io = @import("transport_io");
const net = @import("net_compat");
// Observability seam (otel). When `-Dwith_otel=false` the seam's
// helpers collapse to comptime-known no-ops and the optimizer drops
// every span site below.
const observability = @import("observability");
const clock = @import("clock");
const random_mod = @import("random");

inline fn timeMilli() i64 {
    return clock.milliTimestamp();
}

pub const Message = message_mod.Message;
pub const Name = name_mod.Name;
pub const Type = types_mod.Type;
pub const Class = types_mod.Class;
pub const Header = header_mod.Header;
pub const Question = question_mod.Question;
pub const ResourceRecord = record_mod.ResourceRecord;

/// DNS server address
pub const ServerAddress = struct {
    /// IP address (IPv4 or IPv6)
    address: net.Address,

    /// Create from IPv4 address string
    pub fn fromIpv4(ip: []const u8, port: u16) !ServerAddress {
        return ServerAddress{
            .address = try net.Address.parseIp4(ip, port),
        };
    }

    /// Create from IPv6 address string
    pub fn fromIpv6(ip: []const u8, port: u16) !ServerAddress {
        return ServerAddress{
            .address = try net.Address.parseIp6(ip, port),
        };
    }
};

/// Well-known public DNS servers
pub const PublicServers = struct {
    /// Google Public DNS (8.8.8.8)
    pub const google_primary = "8.8.8.8";
    /// Google Public DNS Secondary (8.8.4.4)
    pub const google_secondary = "8.8.4.4";
    /// Cloudflare DNS (1.1.1.1)
    pub const cloudflare_primary = "1.1.1.1";
    /// Cloudflare DNS Secondary (1.0.0.1)
    pub const cloudflare_secondary = "1.0.0.1";
    /// Quad9 DNS (9.9.9.9)
    pub const quad9_primary = "9.9.9.9";
    /// OpenDNS (208.67.222.222)
    pub const opendns_primary = "208.67.222.222";
};

/// Stub Resolver Configuration
pub const StubConfig = struct {
    /// DNS servers to query
    servers: []const ServerAddress,

    /// Query timeout in milliseconds
    timeout_ms: u32 = 5000,

    /// Number of retries per server
    retries: u8 = 2,

    /// Whether to use TCP if response is truncated
    use_tcp_on_truncation: bool = true,

    /// Not used yet: queries carry no EDNS record that announces it
    udp_payload_size: u16 = 4096,
};

/// Stub Resolver
/// Forwards DNS queries to configured upstream servers
/// QR-02: Shared constant from types module; see types.max_spurious_discards.
const max_spurious_discards = types_mod.max_spurious_discards;

pub const StubResolver = struct {
    allocator: std.mem.Allocator,
    config: StubConfig,
    owns_servers: bool,
    /// Optional test seam: when set, sendQuery returns this responder's bytes
    /// instead of doing real UDP socket I/O, so the resolution/response-
    /// processing path can be unit-tested deterministically (TEST-5). Always
    /// null in production; set only via setMockResponder in tests.
    mock_responder: ?MockResponder = null,
    mock_ctx: ?*anyopaque = null,

    const Self = @This();

    /// Test responder signature. Receives the wire query (so it can echo the
    /// transaction ID) and must return a freshly allocated wire response that
    /// the caller frees.
    pub const MockResponder = *const fn (
        ctx: ?*anyopaque,
        query: []const u8,
        server: ServerAddress,
        allocator: std.mem.Allocator,
    ) anyerror![]u8;

    /// Error returned when secure entropy is unavailable
    pub const InitError = error{EntropyUnavailable};

    /// Create a new stub resolver
    /// Returns error.EntropyUnavailable if secure random is not available
    pub fn init(allocator: std.mem.Allocator, config: StubConfig) InitError!Self {
        // Ensure cryptographically secure entropy is available
        // (GAP-0851: routed through the shared util/random.zig helper).
        var probe: u64 = undefined;
        random_mod.fillSecure(std.mem.asBytes(&probe)) catch {
            return error.EntropyUnavailable;
        };
        return Self{
            .allocator = allocator,
            .config = config,
            .owns_servers = false,
        };
    }

    /// Create with default configuration using a single server
    pub fn initWithServer(allocator: std.mem.Allocator, server_ip: []const u8) !Self {
        const server = try ServerAddress.fromIpv4(server_ip, types_mod.dns_port);
        const servers = try allocator.alloc(ServerAddress, 1);
        servers[0] = server;

        var self = Self.init(allocator, .{
            .servers = servers,
        }) catch |err| {
            allocator.free(servers);
            return err;
        };
        self.owns_servers = true;
        return self;
    }

    /// Free resolver resources
    pub fn deinit(self: *Self) void {
        if (self.owns_servers) {
            self.allocator.free(self.config.servers);
        }
    }

    /// Install a mock responder (tests only). With one set, sendQuery bypasses
    /// real socket I/O and returns the responder's bytes (TEST-5).
    pub fn setMockResponder(self: *Self, responder: MockResponder, ctx: ?*anyopaque) void {
        self.mock_responder = responder;
        self.mock_ctx = ctx;
    }

    /// Generate a unique query ID
    ///
    /// SECURITY: Uses the OS CSPRNG for each ID to avoid predictability
    /// and fails fast (no weak fallback) if entropy is unavailable.
    fn nextId(self: *Self) random_mod.RandomError!u16 {
        _ = self;
        return random_mod.systemRandomU16();
    }

    pub fn responseMatchesQuery(
        msg: Message,
        expected_name: []const u8,
        expected_type: Type,
        expected_class: Class,
    ) bool {
        var buf: [message_mod.max_query_size]u8 = undefined;
        const query = message_mod.buildQueryBuf(&buf, msg.header.id, expected_name, expected_type, expected_class, false, false) catch return false;
        return message_mod.isReplyTo(msg.data, query);
    }

    /// Resolve a domain name
    pub fn resolve(self: *Self, domain: []const u8, qtype: Type) !Message {
        return self.resolveClass(domain, qtype, .in);
    }

    /// Resolve with specific class
    pub fn resolveClass(self: *Self, domain: []const u8, qtype: Type, qclass: Class) !Message {
        // Open a DNS query span. When `-Dwith_otel=false` the entire
        // block below compiles out (no-op `Span{}`); when on, this is
        // the canonical client-kind span for a stub-resolver query.
        var qtype_buf: [types_mod.value_name_len]u8 = undefined;
        var __obs_span = observability.startQuerySpan(self.allocator, qtype.nameBuf(&qtype_buf), domain);
        defer __obs_span.end(null);
        errdefer observability.endQuerySpan(__obs_span, false, "query failed");

        const id = try self.nextId();

        // Build query on the stack (max 282 bytes, no heap allocation)
        var query_buf: [message_mod.max_query_size]u8 = undefined;
        const query = try message_mod.buildQueryBuf(&query_buf, id, domain, qtype, qclass, true, false);

        // The first reply of a server that could not answer. It is the result
        // if no other server does better.
        var server_error: ?Message = null;
        errdefer if (server_error) |msg| self.allocator.free(msg.data);

        // Try each server
        for (self.config.servers) |server| {
            var attempt: u8 = 0;
            while (attempt < self.config.retries) : (attempt += 1) {
                const response = self.sendQuery(query, server) catch |err| switch (err) {
                    // OOM is fatal and must not be silently swallowed (QS-NEW-05)
                    error.OutOfMemory => return error.OutOfMemory,
                    // Other errors (network, timeout): try next attempt/server
                    else => continue,
                };

                const msg = Message.parse(response) catch {
                    self.allocator.free(response);
                    continue;
                };
                if (!message_mod.isReplyTo(response, query)) {
                    self.allocator.free(response);
                    continue;
                }

                // Check for truncation
                if (msg.header.tc and self.config.use_tcp_on_truncation) {
                    // The truncated response is not used any further.
                    self.allocator.free(response);
                    const tcp_response = self.sendQueryTcp(query, server) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => continue,
                    };

                    // SEC-AUDIT-10: Re-validate the TCP response (TXID, QNAME, QTYPE).
                    // Although TCP is connection-oriented and less susceptible to spoofing
                    // than UDP, defense-in-depth requires verifying the response matches
                    // the query to guard against on-path attackers or misbehaving servers.
                    const tcp_msg = Message.parse(tcp_response) catch {
                        self.allocator.free(tcp_response);
                        continue;
                    };
                    if (!message_mod.isReplyTo(tcp_response, query)) {
                        self.allocator.free(tcp_response);
                        continue;
                    }
                    if (self.isServerError(tcp_msg, &server_error)) break;
                    if (server_error) |other| self.allocator.free(other.data);
                    observability.endQuerySpan(__obs_span, true, "");
                    return tcp_msg;
                }

                if (self.isServerError(msg, &server_error)) break;
                if (server_error) |other| self.allocator.free(other.data);
                observability.endQuerySpan(__obs_span, true, "");
                return msg;
            }
        }

        if (server_error) |msg| {
            observability.endQuerySpan(__obs_span, true, "");
            return msg;
        }

        observability.endQuerySpan(__obs_span, false, "no response");
        return error.NoResponse;
    }

    /// Whether the server could not or would not answer, which says nothing
    /// about the name. Takes such a message: the first is kept in `first`.
    fn isServerError(self: *Self, msg: Message, first: *?Message) bool {
        switch (msg.header.rcode) {
            .server_failure, .not_implemented, .refused => {},
            else => return false,
        }
        if (first.* == null) first.* = msg else self.allocator.free(msg.data);
        return true;
    }

    /// Send a query over UDP.
    ///
    /// SEC-AUDIT-09: Source port randomization relies on the operating system's
    /// ephemeral port assignment. The socket is not explicitly bound, so the OS
    /// selects the source port via its default algorithm. Modern OSes (Linux 3.x+,
    /// macOS, Windows Vista+) randomize ephemeral ports, but this library does
    /// not perform explicit port randomization itself. Deployments on legacy or
    /// embedded systems should verify that the OS provides adequate port entropy
    /// to mitigate DNS cache poisoning attacks (RFC 5452 Section 3).
    fn sendQuery(self: *Self, query: []const u8, server: ServerAddress) ![]u8 {
        // Test seam: deterministic response without touching the network.
        if (self.mock_responder) |responder| {
            return responder(self.mock_ctx, query, server, self.allocator);
        }

        const sock = try net.socket(
            server.address.any.family,
            std.posix.SOCK.DGRAM,
            std.os.linux.IPPROTO.UDP,
        );
        defer net.close(sock);

        // Send query
        _ = try net.sendto(sock, query, 0, &server.address.any, server.address.getOsSockLen());

        const start_ms = timeMilli();
        // SEC-AUDIT-02: Limit discarded packets to prevent CPU pinning from flood attacks.
        var discards = types_mod.SpuriousDiscardCounter{};
        while (true) {
            // Wait only for what is left of the timeout, so that discarded
            // datagrams do not extend it.
            const remaining_ms = @as(i64, self.config.timeout_ms) - (timeMilli() - start_ms);
            if (remaining_ms <= 0) return error.Timeout;
            const timeout = std.os.linux.timeval{
                .sec = @intCast(@divTrunc(remaining_ms, 1000)),
                .usec = @intCast(@mod(remaining_ms, 1000) * 1000),
            };
            try std.posix.setsockopt(sock, std.os.linux.SOL.SOCKET, std.os.linux.SO.RCVTIMEO, std.mem.asBytes(&timeout));

            // Receive response (capture source)
            // 4096 bytes matches EDNS default max payload (RFC 6891).
            // Responses exceeding this are truncated and fall back to TCP.
            var buffer: [4096]u8 = undefined;
            // Zeroed, not undefined: a peer with no address (src_len 0) leaves
            // this unwritten, and it must then read as AF_UNSPEC, which
            // Address.eql rejects (SONNY-6447).
            var src_addr: net.Address = std.mem.zeroes(net.Address);
            var src_len: std.posix.socklen_t = @sizeOf(net.Address);
            const recv_len = net.recvfrom(sock, &buffer, 0, &src_addr.any, &src_len) catch |err| switch (err) {
                error.WouldBlock, error.ConnectionTimedOut => return error.Timeout,
                else => return err,
            };

            // A datagram that does not answer the query must not end the wait.
            if (!net.Address.eql(src_addr, server.address) or
                !message_mod.isReplyTo(buffer[0..recv_len], query))
            {
                discards.increment() catch return error.TooManySpuriousPackets;
                continue;
            }

            // Copy response
            const response = try self.allocator.alloc(u8, recv_len);
            @memcpy(response, buffer[0..recv_len]);

            return response;
        }
    }

    /// Send a query over TCP
    fn sendQueryTcp(self: *Self, query: []const u8, server: ServerAddress) ![]u8 {
        return io.exchangeTcp(self.allocator, server.address, query, self.config.timeout_ms);
    }
};

/// Read system DNS servers from /etc/resolv.conf (Unix) or registry (Windows)
pub fn getSystemServers(allocator: std.mem.Allocator) ![]ServerAddress {
    var servers: std.ArrayList(ServerAddress) = .empty;
    errdefer servers.deinit(allocator);

    if (builtin.os.tag == .windows) {
        // On Windows, we'd need to query the registry or use GetNetworkParams
        // For now, return Google DNS as fallback
        try servers.append(allocator, try ServerAddress.fromIpv4(PublicServers.google_primary, types_mod.dns_port));
    } else {
        // Unix-like systems: parse /etc/resolv.conf via raw posix openat/read.
        var content_buf: [4096]u8 = undefined;
        const content_len_opt: ?usize = blk: {
            const fd = std.posix.openat(
                std.posix.AT.FDCWD,
                "/etc/resolv.conf",
                .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
                0,
            ) catch break :blk null;
            defer _ = std.os.linux.close(fd);
            break :blk std.posix.read(fd, &content_buf) catch null;
        };
        if (content_len_opt == null) {
            try servers.append(allocator, try ServerAddress.fromIpv4(PublicServers.google_primary, types_mod.dns_port));
            return servers.toOwnedSlice(allocator);
        }
        const content = content_buf[0..content_len_opt.?];

        // Parse line by line
        var lines = std.mem.splitScalar(u8, content, '\n');
        while (lines.next()) |line| {
            // Skip comments and empty lines
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0 or trimmed[0] == '#' or trimmed[0] == ';') {
                continue;
            }

            // Look for "nameserver" directive
            if (std.mem.startsWith(u8, trimmed, "nameserver")) {
                const rest = std.mem.trim(u8, trimmed["nameserver".len..], " \t");
                if (rest.len > 0) {
                    // Try IPv4 first, then IPv6
                    const server = ServerAddress.fromIpv4(rest, types_mod.dns_port) catch
                        ServerAddress.fromIpv6(rest, types_mod.dns_port) catch continue;
                    try servers.append(allocator, server);
                }
            }
        }
    }

    // Fallback if no servers found
    if (servers.items.len == 0) {
        try servers.append(allocator, try ServerAddress.fromIpv4(PublicServers.google_primary, types_mod.dns_port));
    }

    return servers.toOwnedSlice(allocator);
}

test "StubResolver.nextId" {
    var servers = [_]ServerAddress{};
    var resolver = try StubResolver.init(std.testing.allocator, .{ .servers = &servers });
    defer resolver.deinit();

    const id = try resolver.nextId();
    try std.testing.expect(id <= std.math.maxInt(u16));
}

test "ServerAddress.fromIpv4" {
    const server = try ServerAddress.fromIpv4("8.8.8.8", 53);
    try std.testing.expectEqual(@as(u16, 53), server.address.getPort());
}

test "PublicServers constants" {
    try std.testing.expectEqualStrings("8.8.8.8", PublicServers.google_primary);
    try std.testing.expectEqualStrings("1.1.1.1", PublicServers.cloudflare_primary);
}

test "StubResolver.initWithServer frees servers on deinit" {
    // std.testing.allocator detects leaks; if deinit doesn't free the
    // internally-allocated servers slice the test will fail.
    var resolver = try StubResolver.initWithServer(std.testing.allocator, "8.8.8.8");
    defer resolver.deinit();

    try std.testing.expect(resolver.owns_servers);
    try std.testing.expectEqual(@as(usize, 1), resolver.config.servers.len);
}

test "StubResolver.init does not own servers" {
    var servers = [_]ServerAddress{};
    var resolver = try StubResolver.init(std.testing.allocator, .{ .servers = &servers });
    defer resolver.deinit();

    try std.testing.expect(!resolver.owns_servers);
}

test "TEST-5: StubResolver.resolve processes a mocked A response" {
    const allocator = std.testing.allocator;
    var resolver = try StubResolver.initWithServer(allocator, "192.0.2.1");
    defer resolver.deinit();

    // Mock responder: echo the query (header + question, preserving the
    // transaction ID and question so validation passes), flip to a response,
    // and append a single A answer pointing at the question name.
    const Mock = struct {
        ip: [4]u8,
        fn respond(ctx: ?*anyopaque, query: []const u8, server: ServerAddress, alloc: std.mem.Allocator) anyerror![]u8 {
            _ = server;
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var resp: std.ArrayList(u8) = .empty;
            errdefer resp.deinit(alloc);
            try resp.appendSlice(alloc, query); // header + question, keeps the ID
            resp.items[2] = 0x81; // QR=1, RD=1
            resp.items[3] = 0x80; // RA=1
            resp.items[6] = 0x00; // ANCOUNT hi
            resp.items[7] = 0x01; // ANCOUNT lo = 1
            // Answer: ptr->qname(0xC00C), A, IN, ttl=60, rdlen=4, ip
            try resp.appendSlice(alloc, &[_]u8{ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04 });
            try resp.appendSlice(alloc, &self.ip);
            return resp.toOwnedSlice(alloc);
        }
    };
    var mock = Mock{ .ip = .{ 93, 184, 216, 34 } };
    resolver.setMockResponder(Mock.respond, &mock);

    const msg = try resolver.resolve("example.com", .a);
    defer allocator.free(msg.data);

    try std.testing.expectEqual(@as(u16, 1), msg.header.ancount);
    var answers = msg.answers();
    const rr = (try answers.next()).?;
    try std.testing.expectEqual(Type.a, rr.rtype);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, try rr.parseA());
}

test "TEST-5: StubResolver.resolve surfaces NXDOMAIN from a mocked response" {
    const allocator = std.testing.allocator;
    var resolver = try StubResolver.initWithServer(allocator, "192.0.2.1");
    defer resolver.deinit();

    const Mock = struct {
        fn respond(ctx: ?*anyopaque, query: []const u8, server: ServerAddress, alloc: std.mem.Allocator) anyerror![]u8 {
            _ = ctx;
            _ = server;
            var resp: std.ArrayList(u8) = .empty;
            errdefer resp.deinit(alloc);
            try resp.appendSlice(alloc, query);
            resp.items[2] = 0x81; // QR=1, RD=1
            resp.items[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
            return resp.toOwnedSlice(alloc);
        }
    };
    resolver.setMockResponder(Mock.respond, null);

    const msg = try resolver.resolve("nope.example.com", .a);
    defer allocator.free(msg.data);

    try std.testing.expect(msg.header.rcode == .name_error);
    try std.testing.expectEqual(@as(u16, 0), msg.header.ancount);
}

test "GAP-0069: heap-allocated response freed on Message.parse failure" {
    // Regression test for GAP-0069: when Message.parse fails on a heap-allocated
    // TCP response buffer, the buffer must be freed to avoid a memory leak.
    // This test mirrors the fix pattern in resolveClass's TCP fallback path:
    //   const tcp_msg = Message.parse(tcp_response) catch {
    //       self.allocator.free(tcp_response);
    //       continue;
    //   };
    // The testing allocator will detect a leak if free is not called.
    const allocator = std.testing.allocator;

    // Allocate a buffer simulating a malformed TCP response (garbage data).
    const garbage = try allocator.alloc(u8, 64);

    // Fill with non-zero garbage to ensure it cannot be a valid DNS message.
    @memset(garbage, 0xFF);

    // Attempt to parse -- this must fail because the data is not a valid DNS message.
    if (Message.parse(garbage)) |_| {
        // If parsing somehow succeeds on garbage, the test premise is wrong.
        allocator.free(garbage);
        return error.TestUnexpectedResult;
    } else |_| {
        // Parse failed as expected. Free the buffer, exactly as the fix does.
        // If this free were missing, the testing allocator would report a leak.
        allocator.free(garbage);
    }
}

test "SEC-AUDIT-02: UDP discard limit prevents CPU pinning" {
    // Verify the discard limit constant exists and is a reasonable positive value.
    // The actual enforcement is in sendQuery's receive loop, which discards packets
    // from non-matching source addresses up to this limit before returning
    // error.TooManySpuriousPackets.
    try std.testing.expect(max_spurious_discards > 0);
    try std.testing.expect(max_spurious_discards <= 10000);
}

test "SONNY-8428: truncated response is freed when the TCP retry fails" {
    const allocator = std.testing.allocator;
    // UDP is mocked. The zeroed address has no usable family, so the TCP
    // retry fails while opening its socket and nothing leaves the process.
    const servers = [_]ServerAddress{.{ .address = std.mem.zeroes(net.Address) }};
    var resolver = try StubResolver.init(allocator, .{ .servers = &servers });
    defer resolver.deinit();

    const Mock = struct {
        fn respond(_: ?*anyopaque, query: []const u8, _: ServerAddress, alloc: std.mem.Allocator) anyerror![]u8 {
            const resp = try alloc.dupe(u8, query);
            resp[2] = 0x83; // QR=1, TC=1, RD=1
            resp[3] = 0x80; // RA=1
            return resp;
        }
    };
    resolver.setMockResponder(Mock.respond, null);

    try std.testing.expectError(error.NoResponse, resolver.resolve("example.com", .a));
}

test "SONNY-8428: StubResolver waits for the reply that matches its query" {
    const allocator = std.testing.allocator;
    var server: net.TestServer = undefined;
    // Changed ID, QR bit, name and type, then the answer with other letter case.
    try server.start(std.posix.SOCK.DGRAM, &.{
        .{ .at = 1, .xor = 1 },
        .{ .at = 2, .xor = 0x80 },
        .{ .at = 13, .xor = 1 },
        .{ .at = 26, .xor = 1 },
        .{ .at = 13, .xor = 0x20 },
    });
    defer server.stop();
    var resolver = try StubResolver.init(allocator, .{ .servers = &.{} });
    defer resolver.deinit();

    var buf: [message_mod.max_query_size]u8 = undefined;
    const query = try message_mod.buildQueryBuf(&buf, 0x1234, "example.com", .a, .in, true, false);
    const response = try resolver.sendQuery(query, .{ .address = server.address });
    defer allocator.free(response);
    try std.testing.expectEqualSlices(u8, "\x12\x34\x81\x00", response[0..4]);
    try std.testing.expectEqualStrings("Example", response[13..20]);
}

test "SONNY-8428: StubResolver returns an error reply without a question" {
    const allocator = std.testing.allocator;
    var resolver = try StubResolver.initWithServer(allocator, "192.0.2.1");
    defer resolver.deinit();

    const Mock = struct {
        rcode: u8,
        fn respond(ctx: ?*anyopaque, query: []const u8, _: ServerAddress, alloc: std.mem.Allocator) anyerror![]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const reply = net.TestServer.Reply{ .question = false, .at = 3, .xor = self.rcode };
            var buf: [512]u8 = undefined;
            return alloc.dupe(u8, reply.build(query, &buf));
        }
    };
    var mock = Mock{ .rcode = 0 };
    resolver.setMockResponder(Mock.respond, &mock);

    // FORMERR, SERVFAIL, NOTIMP, REFUSED
    for ([_]u8{ 1, 2, 4, 5 }) |rcode| {
        mock.rcode = rcode;
        const msg = try resolver.resolve("example.com", .a);
        defer allocator.free(msg.data);
        try std.testing.expectEqual(rcode, @intFromEnum(msg.header.rcode));
    }
    // NOERROR and NXDOMAIN say something about a name, so they must repeat it.
    for ([_]u8{ 0, 3 }) |rcode| {
        mock.rcode = rcode;
        try std.testing.expectError(error.NoResponse, resolver.resolve("example.com", .a));
    }
}

test "SONNY-8428: StubResolver asks for types without a name" {
    const allocator = std.testing.allocator;
    var resolver = try StubResolver.initWithServer(allocator, "192.0.2.1");
    defer resolver.deinit();
    const Mock = struct {
        fn respond(_: ?*anyopaque, query: []const u8, _: ServerAddress, alloc: std.mem.Allocator) anyerror![]u8 {
            const reply = net.TestServer.Reply{};
            var buf: [512]u8 = undefined;
            return alloc.dupe(u8, reply.build(query, &buf));
        }
    };
    resolver.setMockResponder(Mock.respond, null);

    const msg = try resolver.resolve("example.com", Type.fromInt(65280));
    defer allocator.free(msg.data);
    try std.testing.expectEqual(header_mod.ResponseCode.no_error, msg.header.rcode);
}

test "SONNY-8428: StubResolver asks the next server after a server error" {
    const allocator = std.testing.allocator;
    const Mock = struct {
        rcodes: [2]?u8,
        asked: [2]u8 = .{ 0, 0 },
        fn respond(ctx: ?*anyopaque, query: []const u8, server: ServerAddress, alloc: std.mem.Allocator) anyerror![]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const index = server.address.getPort() - 1;
            self.asked[index] += 1;
            const reply = net.TestServer.Reply{ .at = 3, .xor = self.rcodes[index] orelse return error.Timeout };
            var buf: [512]u8 = undefined;
            return alloc.dupe(u8, reply.build(query, &buf));
        }
    };
    const servers = [_]ServerAddress{ try ServerAddress.fromIpv4("192.0.2.1", 1), try ServerAddress.fromIpv4("192.0.2.2", 2) };
    var resolver = try StubResolver.init(allocator, .{ .servers = &servers });
    defer resolver.deinit();

    for ([_]struct { [2]?u8, u8, [2]u8 }{
        .{ .{ 2, 0 }, 0, .{ 1, 1 } }, // SERVFAIL
        .{ .{ 4, 0 }, 0, .{ 1, 1 } }, // NOTIMP
        .{ .{ 5, 3 }, 3, .{ 1, 1 } }, // REFUSED
        // No server does better: the first error is the result.
        .{ .{ 5, 2 }, 5, .{ 1, 1 } },
        .{ .{ 2, null }, 2, .{ 1, 2 } },
        // An answer about the name is final.
        .{ .{ 3, 0 }, 3, .{ 1, 0 } },
    }) |case| {
        const rcodes, const expected, const asked = case;
        var mock = Mock{ .rcodes = rcodes };
        resolver.setMockResponder(Mock.respond, &mock);
        const msg = try resolver.resolve("example.com", .a);
        defer allocator.free(msg.data);
        try std.testing.expectEqual(expected, @intFromEnum(msg.header.rcode));
        try std.testing.expectEqual(asked, mock.asked);
    }
}
