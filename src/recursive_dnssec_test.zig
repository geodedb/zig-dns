// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Tests of the DNSSEC validation of the recursive resolver against a small
//! tree of signed zones: the root, "test" and "example.test". The zone
//! "plain.test" is delegated without DNSSEC.

const std = @import("std");
const recursive = @import("recursive.zig");
const dnssec_mod = @import("dnssec");
const question_mod = @import("question");
const record_mod = @import("record");

const Type = recursive.Type;
const RecursiveResolver = recursive.RecursiveResolver;
const RecursiveConfig = recursive.RecursiveConfig;
const ResolveStatus = recursive.ResolveStatus;
const Status = dnssec_mod.ValidationResult;
const calculateKeyTag = record_mod.ResourceRecord.calculateKeyTag;
// fips-exempt: non-security — test-only signatures from fixed seeds, checked by
// the validator through the seam.
const Ed25519 = std.crypto.sign.Ed25519;

/// Canonical wire form of a dotted name, at compile time.
fn wire(comptime dotted: []const u8) []const u8 {
    return comptime blk: {
        var out: []const u8 = "";
        var labels = std.mem.tokenizeScalar(u8, dotted, '.');
        while (labels.next()) |label| out = out ++ [_]u8{label.len} ++ label;
        break :blk out ++ "\x00";
    };
}

/// RDATA of an NSEC record for types below 64.
fn nsec(comptime next: []const u8, comptime list: []const Type) []const u8 {
    return comptime blk: {
        var bits = [_]u8{0} ** 8;
        for (list) |t| bits[t.toInt() / 8] |= 0x80 >> (t.toInt() % 8);
        const final = bits;
        break :blk wire(next) ++ "\x00\x08" ++ final;
    };
}

/// A zone with a key signing key, which signs the DNSKEY RRset only, and a
/// zone signing key for everything else.
const Zone = struct {
    name: []const u8,
    seed: u8,

    fn key(self: Zone, is_ksk: bool) Ed25519.KeyPair {
        const seed = [_]u8{self.seed + @intFromBool(is_ksk)} ** 32;
        return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
    }

    fn dnskey(self: Zone, is_ksk: bool) [36]u8 {
        return [_]u8{ 1, @intFromBool(is_ksk), 3, 15 } ++ self.key(is_ksk).public_key.toBytes();
    }

    /// RDATA of the DS record for the key signing key.
    fn ds(self: Zone) [36]u8 {
        const rdata = self.dnskey(true);
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(self.name);
        hasher.update(&rdata);
        var out: [36]u8 = undefined;
        std.mem.writeInt(u16, out[0..2], calculateKeyTag(&rdata), .big);
        out[2..4].* = .{ 15, 2 };
        hasher.final(out[4..]);
        return out;
    }
};

const root = Zone{ .name = wire(""), .seed = 10 };
const tld = Zone{ .name = wire("test"), .seed = 20 };
const example = Zone{ .name = wire("example.test"), .seed = 30 };

/// One RRset, signed by `by` if it is set.
const Set = struct {
    owner: []const u8,
    rtype: Type,
    rdata: []const []const u8,
    by: ?Zone = null,
    /// Labels field of the signature, if the set comes from a wildcard
    labels: ?u8 = null,
    /// How often a signature that does not verify is put before the right one
    broken_signatures: usize = 0,
};

const Reply = struct {
    name: []const u8,
    qtype: Type,
    rcode: u4 = 0,
    /// The reply is also for all names below `name`.
    below: bool = false,
    /// There is no reply.
    lost: bool = false,
    answer: []const Set = &.{},
    authority: []const Set = &.{},
};

fn appendInt(out: *std.ArrayList(u8), comptime T: type, value: T) void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, value, .big);
    out.appendSliceAssumeCapacity(&buf);
}

fn appendRecord(out: *std.ArrayList(u8), owner: []const u8, rtype: Type, rdata: []const u8) void {
    out.appendSliceAssumeCapacity(owner);
    appendInt(out, u16, rtype.toInt());
    appendInt(out, u16, 1);
    appendInt(out, u32, 60);
    appendInt(out, u16, @intCast(rdata.len));
    out.appendSliceAssumeCapacity(rdata);
}

/// RDATA of an RRSIG record (RFC 4034 Section 3.1.8.1). The RDATA of the set
/// must be in canonical order.
fn signSet(buf: []u8, set: Set, by: Zone) []const u8 {
    const is_ksk = set.rtype == .dnskey;
    const owner_labels: u8 = @intCast(dnssec_mod.denial.labelCount(set.owner));
    const labels = set.labels orelse owner_labels - @intFromBool(std.mem.startsWith(u8, set.owner, "\x01*"));

    var rdata = std.ArrayList(u8).initBuffer(buf);
    appendInt(&rdata, u16, set.rtype.toInt());
    rdata.appendSliceAssumeCapacity(&.{ 15, labels });
    appendInt(&rdata, u32, 60);
    appendInt(&rdata, u32, 3_800_000_000); // expiration
    appendInt(&rdata, u32, 1_700_000_000); // inception
    appendInt(&rdata, u16, calculateKeyTag(&by.dnskey(is_ksk)));
    rdata.appendSliceAssumeCapacity(by.name);

    var signed_buf: [4096]u8 = undefined;
    var signed = std.ArrayList(u8).initBuffer(&signed_buf);
    signed.appendSliceAssumeCapacity(rdata.items);
    var owner_buf: [255]u8 = undefined;
    var owner = set.owner;
    if (set.labels != null) {
        for (0..owner_labels - labels) |_| owner = dnssec_mod.denial.parent(owner);
        owner = std.fmt.bufPrint(&owner_buf, "\x01*{s}", .{owner}) catch unreachable;
    }
    for (set.rdata) |member| appendRecord(&signed, owner, set.rtype, member);
    const signature = by.key(is_ksk).sign(signed.items, null) catch unreachable;
    rdata.appendSliceAssumeCapacity(&signature.toBytes());
    return rdata.items;
}

fn appendSection(out: *std.ArrayList(u8), sets: []const Set) u16 {
    var count: u16 = 0;
    for (sets) |set| {
        for (set.rdata) |rdata| appendRecord(out, set.owner, set.rtype, rdata);
        count += @intCast(set.rdata.len);
        const by = set.by orelse continue;
        var buf: [512]u8 = undefined;
        const signature = signSet(&buf, set, by);
        buf[signature.len - 1] ^= 1;
        for (0..set.broken_signatures) |_| appendRecord(out, set.owner, .rrsig, signature);
        buf[signature.len - 1] ^= 1;
        appendRecord(out, set.owner, .rrsig, signature);
        count += @intCast(set.broken_signatures + 1);
    }
    return count;
}

/// Replies of `respond` that a test adds; they come first.
var replies: []const Reply = &.{};
var query_count: usize = 0;

/// DNSKEY RRset in canonical order.
fn keySet(zone: Zone, buf: *[2][36]u8, rdata: *[2][]const u8) Set {
    buf.* = .{ zone.dnskey(false), zone.dnskey(true) };
    rdata.* = .{ &buf[0], &buf[1] };
    return .{ .owner = zone.name, .rtype = .dnskey, .rdata = rdata, .by = zone };
}

/// One server that knows every zone. A question without a reply gets an empty
/// one, which proves nothing.
fn respond(query: []const u8, _: recursive.ServerAddress, allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
    const question = question_mod.Question.parse(query, 12) catch unreachable;
    var name_buf: [255]u8 = undefined;
    const name = dnssec_mod.canonicalName(&name_buf, question.qname, query) catch unreachable;
    query_count += 1;

    var key_buf: [2][36]u8 = undefined;
    var key_rdata: [2][]const u8 = undefined;
    const reply: Reply = blk: {
        for (replies) |reply| {
            if (reply.qtype != question.qtype) continue;
            if (!std.mem.eql(u8, reply.name, name) and !(reply.below and dnssec_mod.denial.isBelow(name, reply.name))) continue;
            if (reply.lost) return allocator.alloc(u8, 0);
            break :blk reply;
        }
        for ([_]Zone{ root, tld, example }, 0..) |zone, i| {
            if (!std.mem.eql(u8, zone.name, name)) continue;
            if (question.qtype == .dnskey) {
                break :blk .{ .name = name, .qtype = .dnskey, .answer = &.{keySet(zone, &key_buf, &key_rdata)} };
            }
            if (question.qtype == .ds and i > 0) {
                const by = if (i == 1) root else tld;
                break :blk .{ .name = name, .qtype = .ds, .answer = &.{.{ .owner = zone.name, .rtype = .ds, .rdata = &.{&zone.ds()}, .by = by }} };
            }
        }
        if (question.qtype == .ds and std.mem.eql(u8, name, wire("plain.test"))) {
            break :blk .{ .name = name, .qtype = .ds, .authority = &.{plain_nsec} };
        }
        if (question.qtype == .ds and std.mem.eql(u8, name, wire("www.example.test"))) {
            break :blk .{ .name = name, .qtype = .ds, .authority = &.{www_nsec} };
        }
        break :blk .{ .name = name, .qtype = question.qtype };
    };

    var out = try std.ArrayList(u8).initCapacity(allocator, 32768);
    errdefer out.deinit(allocator);
    out.appendSliceAssumeCapacity(query[0 .. 12 + question.wire_length]);
    const answers = appendSection(&out, reply.answer);
    var authority = appendSection(&out, reply.authority);
    // A reply without data has an SOA record (RFC 2308 Section 2.2).
    if (answers == 0) authority += appendSection(&out, &.{.{ .owner = root.name, .rtype = .soa, .rdata = &.{"\x00\x00" ++ "\x00\x00\x00\x01" ** 5} }});
    out.items[2] = 0x84; // QR=1, AA=1
    out.items[3] = reply.rcode;
    std.mem.writeInt(u16, out.items[6..8], answers, .big);
    std.mem.writeInt(u16, out.items[8..10], authority, .big);
    std.mem.writeInt(u16, out.items[10..12], 0, .big);
    return out.toOwnedSlice(allocator);
}

const plain_nsec = Set{ .owner = wire("plain.test"), .rtype = .nsec, .rdata = &.{nsec("test", &.{ .ns, .rrsig, .nsec })}, .by = tld };
const www_nsec = Set{ .owner = wire("www.example.test"), .rtype = .nsec, .rdata = &.{nsec("example.test", &.{ .a, .rrsig, .nsec })}, .by = example };
const address = "\x7f\x00\x00\x01";

fn addressOf(owner: []const u8, by: ?Zone) Set {
    return .{ .owner = owner, .rtype = .a, .rdata = &.{address}, .by = by };
}

const Outcome = struct { status: ResolveStatus, dnssec: ?Status };

/// Resolve with the root DS record as trust anchor.
fn resolve(strict: bool, extra: []const Reply, name: []const u8, qtype: Type) !Outcome {
    const ds = root.ds();
    return resolveWith(.{
        .dnssec = true,
        .dnssec_strict = strict,
        .dnssec_trust_anchors = &.{.{
            .zone = ".",
            .key_tag = std.mem.readInt(u16, ds[0..2], .big),
            .algorithm = .ed25519,
            .digest_type = .sha256,
            .data = ds[4..],
            .is_dnskey = false,
        }},
    }, extra, name, qtype);
}

fn resolveWith(config: RecursiveConfig, extra: []const Reply, name: []const u8, qtype: Type) !Outcome {
    replies = extra;
    query_count = 0;
    recursive.testing.setResponder(respond);
    defer recursive.testing.setResponder(null);
    var resolver = try RecursiveResolver.init(std.testing.allocator, config);
    defer resolver.deinit();
    const result = try resolver.resolve(name, qtype);
    defer if (result.answer) |answer| std.testing.allocator.free(answer);
    return .{ .status = result.status, .dnssec = result.dnssec };
}

/// The outcome in both modes: strict mode has an error for everything that is
/// not secure, and bogus data is an error in either mode.
fn expectOutcome(extra: []const Reply, name: []const u8, qtype: Type, status: ResolveStatus, dnssec: Status) !void {
    for ([_]bool{ false, true }) |strict| {
        errdefer std.debug.print("{s} {s}, strict {}\n", .{ name, @tagName(qtype), strict });
        if (dnssec == .bogus or (strict and dnssec != .secure)) {
            try std.testing.expectError(error.DnssecValidationFailed, resolve(strict, extra, name, qtype));
        } else {
            try std.testing.expectEqual(Outcome{ .status = status, .dnssec = dnssec }, try resolve(strict, extra, name, qtype));
        }
    }
}

const www = wire("www.example.test");

test "SONNY-8428: the chain of trust leads from a DS anchor to the zone keys" {
    try expectOutcome(&.{
        .{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} },
    }, "www.example.test", .a, .success, .secure);
}

test "SONNY-8428: unsigned data below a trust anchor needs a proven insecure delegation" {
    const host = wire("host.plain.test");
    try expectOutcome(&.{
        .{ .name = host, .qtype = .a, .answer = &.{addressOf(host, null)} },
    }, "host.plain.test", .a, .success, .insecure);

    try expectOutcome(&.{
        .{ .name = www, .qtype = .a, .answer = &.{addressOf(www, null)} },
    }, "www.example.test", .a, .success, .bogus);
    // Nothing proves that "plain.test" has no DS record.
    try expectOutcome(&.{
        .{ .name = wire("plain.test"), .qtype = .ds },
        .{ .name = host, .qtype = .a, .answer = &.{addressOf(host, null)} },
    }, "host.plain.test", .a, .success, .bogus);
}

test "SONNY-8428: a zone with unsupported algorithms only is insecure" {
    var sha1 = example.ds();
    sha1[3] = 1; // digest type
    var algorithm = example.ds();
    algorithm[2] = 5; // RSA/SHA-1
    const answer = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} };
    for ([_][]const u8{ &sha1, &algorithm }) |ds| {
        const set = Set{ .owner = example.name, .rtype = .ds, .rdata = &.{ds}, .by = tld };
        try expectOutcome(&.{ answer, .{ .name = example.name, .qtype = .ds, .answer = &.{set} } }, "www.example.test", .a, .success, .insecure);
        // The DS record itself must be signed.
        var unsigned = set;
        unsigned.by = null;
        try expectOutcome(&.{ answer, .{ .name = example.name, .qtype = .ds, .answer = &.{unsigned} } }, "www.example.test", .a, .success, .bogus);
    }
}

test "SONNY-8428: keys and signatures of other zones do not count" {
    const host = wire("host.plain.test");
    try expectOutcome(&.{
        .{ .name = www, .qtype = .a, .answer = &.{addressOf(www, Zone{ .name = example.name, .seed = 90 })} },
    }, "www.example.test", .a, .success, .bogus);
    try expectOutcome(&.{
        .{ .name = host, .qtype = .a, .answer = &.{addressOf(host, example)} },
    }, "host.plain.test", .a, .success, .insecure);
    // The DNSKEY RRset is signed by a key without DS record.
    const other = Zone{ .name = example.name, .seed = 90 };
    try expectOutcome(&.{
        .{ .name = example.name, .qtype = .dnskey, .answer = &.{.{ .owner = example.name, .rtype = .dnskey, .rdata = &.{ &other.dnskey(false), &other.dnskey(true) }, .by = other }} },
        .{ .name = www, .qtype = .a, .answer = &.{addressOf(www, other)} },
    }, "www.example.test", .a, .success, .bogus);
}

test "SONNY-8428: every alias on the way to the answer is validated" {
    const alias = wire("alias.example.test");
    const target = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} };
    const ds = Reply{ .name = alias, .qtype = .ds, .authority = &.{
        .{ .owner = alias, .rtype = .nsec, .rdata = &.{nsec("www.example.test", &.{ .cname, .rrsig, .nsec })}, .by = example },
    } };

    try expectOutcome(&.{ target, ds, .{ .name = alias, .qtype = .a, .answer = &.{
        .{ .owner = alias, .rtype = .cname, .rdata = &.{www}, .by = example },
    } } }, "alias.example.test", .a, .success, .secure);
    try expectOutcome(&.{ target, ds, .{ .name = alias, .qtype = .a, .answer = &.{
        .{ .owner = alias, .rtype = .cname, .rdata = &.{www} },
    } } }, "alias.example.test", .a, .success, .bogus);

    // The weakest link counts, whichever one it is.
    const host = wire("host.plain.test");
    try expectOutcome(&.{ target, .{ .name = host, .qtype = .a, .answer = &.{
        .{ .owner = host, .rtype = .cname, .rdata = &.{www} },
    } } }, "host.plain.test", .a, .success, .insecure);
    try expectOutcome(&.{ .{ .name = host, .qtype = .a, .answer = &.{addressOf(host, null)} }, .{ .name = alias, .qtype = .a, .answer = &.{
        .{ .owner = alias, .rtype = .cname, .rdata = &.{host}, .by = example },
    } } }, "alias.example.test", .a, .success, .insecure);
}

test "SONNY-8428: an alias made from a signed DNAME record is secure" {
    const name = wire("www.old.example.test");
    const old = wire("old.example.test");
    const dname = Set{ .owner = old, .rtype = .dname, .rdata = &.{example.name}, .by = example };
    const target = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} };

    try expectOutcome(&.{ target, .{ .name = name, .qtype = .a, .answer = &.{
        dname, .{ .owner = name, .rtype = .cname, .rdata = &.{www} },
    } } }, "www.old.example.test", .a, .success, .secure);
    // The alias leads somewhere else than the DNAME.
    const other = wire("host.plain.test");
    try expectOutcome(&.{
        .{ .name = other, .qtype = .a, .answer = &.{addressOf(other, null)} },
        .{ .name = name, .qtype = .a, .answer = &.{ dname, .{ .owner = name, .rtype = .cname, .rdata = &.{other} } } },
    }, "www.old.example.test", .a, .success, .bogus);
}

test "SONNY-8428: an answer from a wildcard needs the proof that no closer name exists" {
    const name = wire("a.wild.example.test");
    const expanded = Set{ .owner = name, .rtype = .a, .rdata = &.{address}, .by = example, .labels = 3 };
    const covering = Set{ .owner = wire("*.wild.example.test"), .rtype = .nsec, .rdata = &.{nsec("www.example.test", &.{ .a, .rrsig, .nsec })}, .by = example };
    // Its next name is a name below the one asked.
    const exists = Set{ .owner = wire("*.wild.example.test"), .rtype = .nsec, .rdata = &.{nsec("b.a.wild.example.test", &.{ .a, .rrsig, .nsec })}, .by = example };
    const ds = Reply{ .name = name, .qtype = .ds, .authority = &.{covering} };
    const parent_ds = Reply{ .name = wire("wild.example.test"), .qtype = .ds, .authority = &.{
        .{ .owner = example.name, .rtype = .nsec, .rdata = &.{nsec("*.wild.example.test", &.{ .soa, .ns, .rrsig, .nsec })}, .by = example },
    } };

    for ([_]struct { []const Set, Status }{
        .{ &.{covering}, .secure },
        .{ &.{}, .bogus },
        .{ &.{exists}, .bogus },
    }) |case| {
        const authority, const expected = case;
        try expectOutcome(&.{ ds, parent_ds, .{ .name = name, .qtype = .a, .answer = &.{expanded}, .authority = authority } }, "a.wild.example.test", .a, .success, expected);
    }
}

test "SONNY-8428: replies without the name or the data need a proof" {
    // No data
    try expectOutcome(&.{
        .{ .name = www, .qtype = .aaaa, .authority = &.{www_nsec} },
    }, "www.example.test", .aaaa, .nodata, .secure);
    try expectOutcome(&.{
        .{ .name = www, .qtype = .aaaa },
    }, "www.example.test", .aaaa, .nodata, .bogus);

    // No name: the NSEC record of the zone covers it and the wildcard.
    const apex_nsec = Set{ .owner = example.name, .rtype = .nsec, .rdata = &.{nsec("www.example.test", &.{ .soa, .ns, .rrsig, .nsec })}, .by = example };
    const none = wire("none.example.test");
    const ds = Reply{ .name = none, .qtype = .ds, .rcode = 3, .authority = &.{apex_nsec} };
    try expectOutcome(&.{ ds, .{ .name = none, .qtype = .a, .rcode = 3, .authority = &.{apex_nsec} } }, "none.example.test", .a, .nxdomain, .secure);
    try expectOutcome(&.{ ds, .{ .name = none, .qtype = .a, .rcode = 3 } }, "none.example.test", .a, .nxdomain, .bogus);
    // The same reply to a shortened name covers the names below.
    try expectOutcome(&.{ ds, .{ .name = none, .qtype = .ns, .rcode = 3, .authority = &.{apex_nsec} } }, "a.none.example.test", .a, .nxdomain, .secure);

    // In a zone without DNSSEC there is nothing to prove.
    const host = wire("host.plain.test");
    try expectOutcome(&.{.{ .name = host, .qtype = .a, .rcode = 3 }}, "host.plain.test", .a, .nxdomain, .insecure);
    // No data for a DS record is a statement of the parent zone.
    try expectOutcome(&.{}, "plain.test", .ds, .nodata, .secure);
}

test "SONNY-8428: a server error is never secure" {
    try expectOutcome(&.{.{ .name = www, .qtype = .a, .rcode = 2 }}, "www.example.test", .a, .servfail, .indeterminate);
}

test "SONNY-8428: the number of signature checks is limited" {
    var set = addressOf(www, example);
    set.broken_signatures = 40;
    try expectOutcome(&.{.{ .name = www, .qtype = .a, .answer = &.{set} }}, "www.example.test", .a, .success, .secure);
    set.broken_signatures = 140;
    try expectOutcome(&.{.{ .name = www, .qtype = .a, .answer = &.{set} }}, "www.example.test", .a, .success, .bogus);
}

test "SONNY-8428: a DNSKEY anchor also covers the other keys of its zone" {
    const key = example.dnskey(true);
    const config = RecursiveConfig{
        .dnssec = true,
        .dnssec_strict = true,
        .dnssec_trust_anchors = &.{.{
            .zone = "Example.test.",
            .key_tag = calculateKeyTag(&key),
            .algorithm = .ed25519,
            .digest_type = null,
            .data = &key,
            .is_dnskey = true,
        }},
    };
    const reply = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} };
    try std.testing.expectEqual(Outcome{ .status = .success, .dnssec = .secure }, try resolveWith(config, &.{reply}, "www.example.test", .a));
    // Other zones are outside of the chain of trust.
    try std.testing.expectError(error.DnssecValidationFailed, resolveWith(config, &.{}, "plain.test", .ds));
}

test "SONNY-8428: validation cleans up on every allocation failure" {
    const ds = root.ds();
    const anchors = [_]dnssec_mod.Validator.TrustAnchor{.{
        .zone = ".",
        .key_tag = std.mem.readInt(u16, ds[0..2], .big),
        .algorithm = .ed25519,
        .digest_type = .sha256,
        .data = ds[4..],
        .is_dnskey = false,
    }};
    replies = &.{.{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} }};
    recursive.testing.setResponder(respond);
    defer recursive.testing.setResponder(null);

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var resolver = RecursiveResolver.init(failing.allocator(), .{ .dnssec = true, .dnssec_trust_anchors = &anchors }) catch continue;
        defer resolver.deinit();
        const result = resolver.resolve("www.example.test", .a) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        try std.testing.expectEqual(Status.secure, result.dnssec.?);
        failing.allocator().free(result.answer.?);
        if (!failing.has_induced_failure) break;
    }
}

test "SONNY-8428: strict mode refuses what is not proven, with a zone key as anchor" {
    const key = example.dnskey(false);
    const config = RecursiveConfig{
        .dnssec = true,
        .dnssec_strict = true,
        .dnssec_trust_anchors = &.{.{
            .zone = "example.test",
            .key_tag = calculateKeyTag(&key),
            .algorithm = .ed25519,
            .digest_type = null,
            .data = &key,
            .is_dnskey = true,
        }},
    };
    const alias = wire("alias.example.test");
    const wild = wire("a.wild.example.test");
    const target = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} };
    try std.testing.expectEqual(Status.secure, (try resolveWith(config, &.{target}, "www.example.test", .a)).dnssec.?);

    var accepted: usize = 0;
    for ([_]Reply{
        // An alias without signature
        .{ .name = alias, .qtype = .a, .answer = &.{.{ .owner = alias, .rtype = .cname, .rdata = &.{www} }} },
        // A wildcard without the proof for it
        .{ .name = wild, .qtype = .a, .answer = &.{.{ .owner = wild, .rtype = .a, .rdata = &.{address}, .by = example, .labels = 3 }} },
        // No name, no data and an error without any proof
        .{ .name = alias, .qtype = .a, .rcode = 3 },
        .{ .name = alias, .qtype = .a },
        .{ .name = alias, .qtype = .a, .rcode = 2 },
    }) |reply| {
        const name = if (reply.name.ptr == wild.ptr) "a.wild.example.test" else "alias.example.test";
        if (resolveWith(config, &.{ target, reply }, name, .a)) |outcome| {
            std.debug.print("accepted: {}\n", .{outcome});
            accepted += 1;
        } else |err| try std.testing.expectEqual(error.DnssecValidationFailed, err);
    }
    try std.testing.expectEqual(@as(usize, 0), accepted);
}

test "SONNY-8428: a name many labels below its zone is validated" {
    // 32 labels below "ip6.arpa", with another zone cut after 12 of them
    const zone_name = "8.b.d.0.1.0.0.2.0.0.0.0.ip6.arpa";
    const host_name = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0." ++ zone_name;
    const host = wire(host_name);
    const ip6 = Zone{ .name = wire("ip6.arpa"), .seed = 40 };
    const net48 = Zone{ .name = wire(zone_name), .seed = 50 };
    var key_buf: [2][2][36]u8 = undefined;
    var key_rdata: [2][2][]const u8 = undefined;
    // The names between the cuts have no records.
    try expectOutcome(&.{
        .{ .name = host, .qtype = .ptr, .answer = &.{.{ .owner = host, .rtype = .ptr, .rdata = &.{www}, .by = net48 }} },
        .{ .name = ip6.name, .qtype = .dnskey, .answer = &.{keySet(ip6, &key_buf[0], &key_rdata[0])} },
        .{ .name = net48.name, .qtype = .dnskey, .answer = &.{keySet(net48, &key_buf[1], &key_rdata[1])} },
        .{ .name = ip6.name, .qtype = .ds, .answer = &.{.{ .owner = ip6.name, .rtype = .ds, .rdata = &.{&ip6.ds()}, .by = root }} },
        .{ .name = net48.name, .qtype = .ds, .answer = &.{.{ .owner = net48.name, .rtype = .ds, .rdata = &.{&net48.ds()}, .by = ip6 }} },
        .{ .name = wire("arpa"), .qtype = .ds, .authority = &.{.{ .owner = root.name, .rtype = .nsec, .rdata = &.{nsec("ip6.arpa", &.{ .ns, .soa, .rrsig, .nsec })}, .by = root }} },
        .{ .name = host, .qtype = .ds, .authority = &.{.{ .owner = host, .rtype = .nsec, .rdata = &.{nsec(zone_name, &.{ .ptr, .rrsig, .nsec })}, .by = net48 }} },
        .{ .name = net48.name, .below = true, .qtype = .ds, .authority = &.{.{ .owner = net48.name, .rtype = .nsec, .rdata = &.{nsec(host_name, &.{ .ns, .soa, .rrsig, .nsec })}, .by = net48 }} },
        .{ .name = ip6.name, .below = true, .qtype = .ds, .authority = &.{.{ .owner = ip6.name, .rtype = .nsec, .rdata = &.{nsec(zone_name, &.{ .ns, .soa, .rrsig, .nsec })}, .by = ip6 }} },
    }, host_name, .ptr, .success, .secure);
    // 11 for the name itself, one DS lookup for each of the 14 labels of the zone
    // that signed the answer, 3 DNSKEY
    try std.testing.expectEqual(@as(usize, 11 + 14 + 3), query_count);
}

test "SONNY-8428: a failed lookup for the chain of trust has its own error" {
    const answer = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, example)} };
    for ([_]bool{ false, true }) |strict| {
        for ([_]Reply{
            .{ .name = www, .qtype = .ds, .lost = true },
            .{ .name = example.name, .qtype = .ds, .lost = true },
            .{ .name = example.name, .qtype = .ds, .rcode = 2 },
            .{ .name = example.name, .qtype = .dnskey, .lost = true },
            .{ .name = root.name, .qtype = .dnskey, .lost = true },
        }) |failed| {
            // A name that is not signed looks the same to the resolver.
            const unsigned = Reply{ .name = www, .qtype = .a, .answer = &.{addressOf(www, null)} };
            try std.testing.expectError(error.DnssecLookupFailed, resolve(strict, &.{ failed, unsigned }, "www.example.test", .a));
            // The DS record of the host itself is not needed if there is a signature.
            if (failed.name.ptr == www.ptr) continue;
            try std.testing.expectError(error.DnssecLookupFailed, resolve(strict, &.{ failed, answer }, "www.example.test", .a));
        }
    }

    // The anchor is one key of the zone, but the other one signed the answer.
    const key = example.dnskey(true);
    const config = RecursiveConfig{ .dnssec = true, .dnssec_trust_anchors = &.{.{
        .zone = "example.test",
        .key_tag = calculateKeyTag(&key),
        .algorithm = .ed25519,
        .digest_type = null,
        .data = &key,
        .is_dnskey = true,
    }} };
    try std.testing.expectError(error.DnssecLookupFailed, resolveWith(config, &.{ .{ .name = example.name, .qtype = .dnskey, .lost = true }, answer }, "www.example.test", .a));
}
