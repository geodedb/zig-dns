// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! TCP Transport for DNS
//!
//! RFC 1035 Section 4.2.2: TCP Usage

const std = @import("std");
const channel = @import("channel");
const message_mod = @import("message");
const io = @import("transport_io");
const net = @import("net_compat");

pub const Channel = channel.Channel;
pub const ChannelKind = channel.ChannelKind;

/// TCP Transport
pub const TcpTransport = struct {
    allocator: std.mem.Allocator,
    address: net.Address,

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator, host: []const u8, port: u16) !Self {
        return Self{
            .allocator = allocator,
            .address = try net.Address.parseIp4(host, port),
        };
    }

    pub fn channel(self: *Self) Channel {
        return Channel{
            .kind = .tcp,
            .ctx = self,
            .vtable = &vtable,
        };
    }

    fn queryImpl(ctx: *anyopaque, wire_req: []const u8, timeout_ms: u32) anyerror![]u8 {
        const self: *Self = @ptrCast(@alignCast(ctx));

        const response = try io.exchangeTcp(self.allocator, self.address, wire_req, timeout_ms);
        errdefer self.allocator.free(response);
        if (!message_mod.isReplyTo(response, wire_req)) return error.ResponseMismatch;
        return response;
    }

    fn closeImpl(_: *anyopaque) void {
        // Connection closed after each query
    }

    const vtable = Channel.VTable{
        .query = queryImpl,
        .close = closeImpl,
    };
};

test "TcpTransport init" {
    const allocator = std.testing.allocator;
    var transport = try TcpTransport.init(allocator, "8.8.8.8", 53);
    _ = transport.channel();
}

/// Query for example.com, A, IN with ID 1.
const test_query = "\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

/// One changed byte each: ID, QR bit, opcode, QDCOUNT, name, type, class.
const test_mismatches = [_]net.TestServer.Reply{
    .{ .at = 1, .xor = 1 },
    .{ .at = 2, .xor = 0x80 },
    .{ .at = 2, .xor = 0x20 },
    .{ .at = 5, .xor = 1 },
    .{ .at = 13, .xor = 1 },
    .{ .at = 26, .xor = 1 },
    .{ .at = 28, .xor = 1 },
};

test "SONNY-8428: TCP query rejects a reply that does not match its query" {
    for (&test_mismatches) |*reply| {
        var server: net.TestServer = undefined;
        try server.start(std.posix.SOCK.STREAM, reply[0..1]);
        defer server.stop();
        var tcp = try TcpTransport.init(std.testing.allocator, "127.0.0.1", server.address.getPort());
        if (tcp.channel().query(test_query, 5000)) |response| {
            std.testing.allocator.free(response);
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expectEqual(error.ResponseMismatch, err);
    }

    // The same reply with other letter case is accepted.
    var server: net.TestServer = undefined;
    try server.start(std.posix.SOCK.STREAM, &.{.{ .at = 13, .xor = 0x20 }});
    defer server.stop();
    var tcp = try TcpTransport.init(std.testing.allocator, "127.0.0.1", server.address.getPort());
    std.testing.allocator.free(try tcp.channel().query(test_query, 5000));
}
