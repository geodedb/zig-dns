// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Authenticated denial of existence: NSEC (RFC 4035 Section 5.4, RFC 6840
//! Section 4) and NSEC3 (RFC 5155 Section 8).
//!
//! All names here are canonical: uncompressed wire format in lower case, as
//! `dnssec.canonicalName` returns them.

const std = @import("std");
const dnssec = @import("dnssec.zig");
const record = @import("record");
const types = @import("types");

const ResourceRecord = record.ResourceRecord;
const Type = types.Type;
const hasType = ResourceRecord.hasTypeInBitmap;

/// Result of looking for a proof.
pub const Proof = enum {
    /// The records do not prove the denial.
    none,
    proven,
    /// The records leave room for unsigned names (Opt-Out), or their hash
    /// parameters are not supported (RFC 9276 Section 3.2).
    insecure,
};

/// What the records of a zone say about a possible zone cut at a name.
pub const Delegation = enum {
    unproven,
    /// The name exists, and it is not a zone cut.
    no_cut,
    /// The name does not exist, so neither do names below it.
    no_name,
    /// A delegation without DS record, or one that may exist unsigned.
    insecure,
};

/// The NSEC and NSEC3 records of one zone.
pub const Denial = struct {
    allocator: std.mem.Allocator,
    zone: []const u8,
    nsecs: std.ArrayList(Nsec) = .empty,
    nsec3s: std.ArrayList(Nsec3) = .empty,
    params: ?Params = null,
    /// Whether there are NSEC3 records with unsupported parameters.
    unsupported: bool = false,

    const Nsec = struct { owner: []const u8, next: []const u8, types: []const u8 };
    const Nsec3 = struct { owner: [20]u8, next: [20]u8, opt_out: bool, types: []const u8 };
    const Params = struct { iterations: u16, salt: []const u8 };

    /// `allocator` should be an arena: nothing is freed. `zone` must stay valid.
    pub fn init(allocator: std.mem.Allocator, zone: []const u8) Denial {
        return .{ .allocator = allocator, .zone = zone };
    }

    /// Add an NSEC or NSEC3 record of `message`, which must stay valid. The
    /// caller must have verified it with a key of the zone, and it must not be
    /// expanded from a wildcard.
    pub fn add(self: *Denial, rr: ResourceRecord, message: []const u8) error{ OutOfMemory, InvalidData }!void {
        var buf: [255]u8 = undefined;
        const owner = try dnssec.canonicalName(&buf, rr.name, message);
        if (!isBelow(owner, self.zone)) return error.InvalidData;
        switch (rr.rtype) {
            .nsec => {
                const nsec = rr.parseNSEC(message) catch return error.InvalidData;
                if (nsec.next_domain.compressed or !isBitmap(nsec.type_bitmaps)) return error.InvalidData;
                var next_buf: [255]u8 = undefined;
                const next = try dnssec.canonicalName(&next_buf, nsec.next_domain, null);
                if (!isBelow(next, self.zone)) return error.InvalidData;
                try self.nsecs.append(self.allocator, .{
                    .owner = try self.allocator.dupe(u8, owner),
                    .next = try self.allocator.dupe(u8, next),
                    .types = nsec.type_bitmaps,
                });
            },
            .nsec3 => try self.addNsec3(rr, owner),
            else => return error.InvalidData,
        }
    }

    fn addNsec3(self: *Denial, rr: ResourceRecord, owner: []const u8) error{ OutOfMemory, InvalidData }!void {
        const nsec3 = rr.parseNSEC3() catch return error.InvalidData;
        if (nsec3.hash_algorithm != .sha1 or nsec3.flags > 1 or nsec3.iterations > dnssec.max_nsec3_iterations) {
            self.unsupported = true;
            return;
        }
        if (owner.len == 1 or !std.mem.eql(u8, parent(owner), self.zone)) return error.InvalidData;
        const hash = dnssec.decodeNsec3OwnerHash(owner) catch return error.InvalidData;
        if (hash.len != 20 or nsec3.next_hashed_owner.len != 20 or !isBitmap(nsec3.type_bitmaps)) return error.InvalidData;
        // All records of a response have the same parameters (RFC 5155 Section 8.2).
        if (self.params) |params| {
            if (params.iterations != nsec3.iterations or !std.mem.eql(u8, params.salt, nsec3.salt)) return error.InvalidData;
        } else {
            self.params = .{ .iterations = nsec3.iterations, .salt = nsec3.salt };
        }
        try self.nsec3s.append(self.allocator, .{
            .owner = hash.data[0..20].*,
            .next = nsec3.next_hashed_owner[0..20].*,
            .opt_out = nsec3.isOptOut(),
            .types = nsec3.type_bitmaps,
        });
    }

    /// Whether `name` and any wildcard that would match it do not exist.
    pub fn nameError(self: *const Denial, name: []const u8) Proof {
        if (!isBelow(name, self.zone)) return .none;
        var buf: [255]u8 = undefined;
        if (self.nsecCovering(name)) |nsec| {
            if (!isEmptyNonTerminal(nsec, name)) {
                const wildcard = wildcardOf(&buf, closestEncloser(nsec, name)) orelse return .none;
                if (self.nsecCovering(wildcard)) |other| {
                    // An empty non-terminal is a name that exists.
                    if (!isEmptyNonTerminal(other, wildcard)) return .proven;
                }
            }
        }
        if (self.encloserNsec3(name)) |encloser| {
            const wildcard = wildcardOf(&buf, encloser.name) orelse return .none;
            if (self.nsec3Covering(wildcard) != null) return if (encloser.opt_out) .insecure else .proven;
        }
        return self.otherwise();
    }

    /// Whether `name` has no records of type `qtype`, neither its own ones nor
    /// from a wildcard.
    pub fn noData(self: *const Denial, name: []const u8, qtype: Type) Proof {
        if (!isBelow(name, self.zone)) return .none;
        var buf: [255]u8 = undefined;
        if (self.nsecMatching(name)) |nsec| {
            return if (lacksType(nsec.types, name, qtype)) .proven else .none;
        }
        if (self.nsecCovering(name)) |nsec| {
            if (isEmptyNonTerminal(nsec, name)) return .proven;
            const wildcard = wildcardOf(&buf, closestEncloser(nsec, name)) orelse return .none;
            if (self.nsecMatching(wildcard)) |match| {
                if (lacksType(match.types, wildcard, qtype)) return .proven;
            }
        }

        if (self.nsec3Matching(name)) |nsec3| {
            // An empty non-terminal has a record with an empty bitmap.
            const absent = nsec3.types.len == 0 or lacksType(nsec3.types, name, qtype);
            return if (absent) .proven else .none;
        }
        if (self.encloserNsec3(name)) |encloser| {
            if (qtype == .ds and encloser.opt_out) return .insecure;
            const wildcard = wildcardOf(&buf, encloser.name) orelse return .none;
            if (self.nsec3Matching(wildcard)) |match| {
                if (lacksType(match.types, wildcard, qtype)) return if (encloser.opt_out) .insecure else .proven;
            }
        }
        return self.otherwise();
    }

    /// Whether no name closer to `name` than the wildcard "*." + the last
    /// `labels` labels of it exists, so that an answer from this wildcard is
    /// the right one (RFC 4035 Section 5.3.4, RFC 5155 Section 8.8).
    pub fn noCloserMatch(self: *const Denial, name: []const u8, labels: usize) Proof {
        if (!isBelow(name, self.zone)) return .none;
        const count = labelCount(name);
        if (labels >= count) return .none;
        if (self.nsecCovering(name)) |nsec| {
            if (!isEmptyNonTerminal(nsec, name) and labelCount(closestEncloser(nsec, name)) == labels) return .proven;
        }
        var next_closer = name;
        for (0..count - labels - 1) |_| next_closer = parent(next_closer);
        if (self.nsec3Covering(next_closer)) |nsec3| return if (nsec3.opt_out) .insecure else .proven;
        return self.otherwise();
    }

    /// What the records say about a zone cut at `name`, which must be below the
    /// zone. The caller has found no DS record there.
    pub fn delegation(self: *const Denial, name: []const u8) Delegation {
        if (!isBelow(name, self.zone) or std.mem.eql(u8, name, self.zone)) return .unproven;
        if (self.nsecMatching(name)) |nsec| return delegationFromTypes(nsec.types);
        if (self.nsecCovering(name)) |nsec| {
            return if (isEmptyNonTerminal(nsec, name)) .no_cut else .no_name;
        }
        if (self.nsec3Matching(name)) |nsec3| return delegationFromTypes(nsec3.types);
        if (self.encloserNsec3(name)) |encloser| return if (encloser.opt_out) .insecure else .no_name;
        return if (self.unsupported) .insecure else .unproven;
    }

    fn otherwise(self: *const Denial) Proof {
        return if (self.unsupported) .insecure else .none;
    }

    fn nsecMatching(self: *const Denial, name: []const u8) ?Nsec {
        for (self.nsecs.items) |nsec| {
            if (std.mem.eql(u8, nsec.owner, name)) return nsec;
        }
        return null;
    }

    fn nsecCovering(self: *const Denial, name: []const u8) ?Nsec {
        for (self.nsecs.items) |nsec| {
            if (order(name, nsec.owner) != .gt) continue;
            // The next name of the last record is the zone.
            const last = order(nsec.next, nsec.owner) != .gt;
            if (last and !std.mem.eql(u8, nsec.next, self.zone)) continue;
            if (!last and order(name, nsec.next) != .lt) continue;
            // It says nothing about names in another zone or below a DNAME
            // (RFC 6840 Section 4.1).
            if (isBelow(name, nsec.owner) and leavesZone(nsec.types)) continue;
            return nsec;
        }
        return null;
    }

    fn nsec3Matching(self: *const Denial, name: []const u8) ?Nsec3 {
        const hash = self.hashOf(name) orelse return null;
        for (self.nsec3s.items) |nsec3| {
            if (std.mem.eql(u8, &nsec3.owner, &hash)) return nsec3;
        }
        return null;
    }

    fn nsec3Covering(self: *const Denial, name: []const u8) ?Nsec3 {
        const hash = self.hashOf(name) orelse return null;
        for (self.nsec3s.items) |nsec3| {
            const after_owner = std.mem.order(u8, &hash, &nsec3.owner) == .gt;
            const before_next = std.mem.order(u8, &hash, &nsec3.next) == .lt;
            const last = std.mem.order(u8, &nsec3.next, &nsec3.owner) != .gt;
            if (std.mem.eql(u8, &hash, &nsec3.owner)) continue;
            if (if (last) after_owner or before_next else after_owner and before_next) return nsec3;
        }
        return null;
    }

    fn hashOf(self: *const Denial, name: []const u8) ?[20]u8 {
        const params = self.params orelse return null;
        return dnssec.computeNsec3Hash(name, .sha1, params.iterations, params.salt) catch null;
    }

    const Encloser = struct { name: []const u8, opt_out: bool };

    /// Closest encloser proof (RFC 5155 Section 8.3): the longest ancestor of
    /// `name` that exists, and that the name one label longer does not.
    /// `opt_out` is the flag of the record that covers the latter.
    fn encloserNsec3(self: *const Denial, name: []const u8) ?Encloser {
        if (std.mem.eql(u8, name, self.zone) or self.nsec3Matching(name) != null) return null;
        var next_closer = name;
        while (true) {
            const ancestor = parent(next_closer);
            if (self.nsec3Matching(ancestor)) |nsec3| {
                if (leavesZone(nsec3.types)) return null;
                const covering = self.nsec3Covering(next_closer) orelse return null;
                return .{ .name = ancestor, .opt_out = covering.opt_out };
            }
            if (std.mem.eql(u8, ancestor, self.zone)) return null;
            next_closer = ancestor;
        }
    }
};

/// Whether a name with these types has no records of type `qtype` in this zone.
fn lacksType(bitmap: []const u8, name: []const u8, qtype: Type) bool {
    // Without data for ANY the name would not exist.
    if (qtype == .any) return false;
    if (hasType(bitmap, qtype) or hasType(bitmap, .cname)) return false;
    // DS belongs to the parent zone, all other types to the zone itself.
    if (qtype == .ds) return !hasType(bitmap, .soa) or name.len == 1;
    return !isDelegation(bitmap);
}

fn delegationFromTypes(bitmap: []const u8) Delegation {
    if (hasType(bitmap, .ds) or hasType(bitmap, .soa)) return .unproven;
    return if (hasType(bitmap, .ns)) .insecure else .no_cut;
}

fn isDelegation(bitmap: []const u8) bool {
    return hasType(bitmap, .ns) and !hasType(bitmap, .soa);
}

/// Whether names below a name with these types are not in this zone.
fn leavesZone(bitmap: []const u8) bool {
    return isDelegation(bitmap) or hasType(bitmap, .dname);
}

/// Whether `name`, which `nsec` covers, exists because of a name below it.
fn isEmptyNonTerminal(nsec: Denial.Nsec, name: []const u8) bool {
    return isBelow(nsec.next, name);
}

/// Closest existing ancestor of `name`, which `nsec` covers: the longest one
/// that is also an ancestor of a neighbour.
fn closestEncloser(nsec: Denial.Nsec, name: []const u8) []const u8 {
    var ancestor = name;
    while (ancestor.len > 1) {
        ancestor = parent(ancestor);
        if (isBelow(nsec.owner, ancestor) or isBelow(nsec.next, ancestor)) break;
    }
    return ancestor;
}

/// Null if the name would be too long; then it does not exist either, but
/// there is no proof for it.
fn wildcardOf(buf: *[255]u8, name: []const u8) ?[]const u8 {
    if (name.len + 2 > buf.len) return null;
    buf[0..2].* = "\x01*".*;
    @memcpy(buf[2..][0..name.len], name);
    return buf[0 .. 2 + name.len];
}

/// Name without its first label. The root is its own parent.
pub fn parent(name: []const u8) []const u8 {
    return if (name[0] == 0) name else name[1 + @as(usize, name[0]) ..];
}

/// Number of labels, not counting the root.
pub fn labelCount(name: []const u8) usize {
    var count: usize = 0;
    var rest = name;
    while (rest[0] != 0) : (rest = parent(rest)) count += 1;
    return count;
}

/// Whether `name` is `ancestor` or below it.
pub fn isBelow(name: []const u8, ancestor: []const u8) bool {
    var rest = name;
    while (rest.len > ancestor.len) rest = parent(rest);
    return std.mem.eql(u8, rest, ancestor);
}

/// Canonical order (RFC 4034 Section 6.1).
fn order(a: []const u8, b: []const u8) std.math.Order {
    return dnssec.compareDnsNames(a, b) catch unreachable; // canonical names
}

/// Whether `data` is a well-formed type bitmap (RFC 4034 Section 4.1.2).
fn isBitmap(data: []const u8) bool {
    var pos: usize = 0;
    var last_window: ?u8 = null;
    while (pos < data.len) {
        if (pos + 2 > data.len) return false;
        const len = data[pos + 1];
        if (len == 0 or len > 32 or pos + 2 + len > data.len) return false;
        if (last_window) |last| if (data[pos] <= last) return false;
        last_window = data[pos];
        pos += 2 + @as(usize, len);
    }
    return true;
}

// ============================================================================
// Tests
// ============================================================================

/// Canonical wire form of a dotted name, at compile time.
fn wire(comptime dotted: []const u8) []const u8 {
    return comptime blk: {
        var out: []const u8 = "";
        var labels = std.mem.splitScalar(u8, dotted, '.');
        while (labels.next()) |label| out = out ++ [_]u8{label.len} ++ label;
        break :blk out ++ "\x00";
    };
}

/// Type bitmap with one window, for types below 64.
fn testBitmap(comptime list: []const Type) []const u8 {
    return comptime blk: {
        var bits = [_]u8{0} ** 8;
        for (list) |t| bits[t.toInt() / 8] |= 0x80 >> (t.toInt() % 8);
        const final = bits;
        break :blk if (list.len == 0) "" else "\x00\x08" ++ final;
    };
}

const TestZone = struct {
    arena: std.heap.ArenaAllocator,
    denial: Denial,

    fn init(self: *TestZone, zone: []const u8) void {
        self.arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        self.denial = Denial.init(self.arena.allocator(), zone);
    }

    fn deinit(self: *TestZone) void {
        self.arena.deinit();
    }

    fn add(self: *TestZone, owner: []const u8, rtype: Type, rdata: []const u8) !void {
        const fixed = [_]u8{ 0, @intCast(rtype.toInt()), 0, 1, 0, 0, 14, 16, 0, @intCast(rdata.len) };
        const message = try std.mem.concat(self.arena.allocator(), u8, &.{ owner, &fixed, rdata });
        try self.denial.add(try ResourceRecord.parse(message, 0), message);
    }

    fn nsec(self: *TestZone, comptime owner: []const u8, comptime next: []const u8, comptime list: []const Type) !void {
        try self.add(wire(owner), .nsec, comptime wire(next) ++ testBitmap(list));
    }

    fn nsec3(self: *TestZone, comptime owner: []const u8, comptime next: []const u8, comptime flags: u8, comptime list: []const Type) !void {
        var hash: [20]u8 = undefined;
        try dnssec.base32hexDecode(next, &hash);
        const rdata = try std.mem.concat(self.arena.allocator(), u8, &.{ &.{ 1, flags, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20 }, &hash, testBitmap(list) });
        try self.add(wire(owner ++ ".example"), .nsec3, rdata);
    }
};

test "NSEC: examples of RFC 4035 Appendix B" {
    var zone: TestZone = undefined;
    zone.init(wire("example"));
    defer zone.deinit();
    const denial = &zone.denial;

    // B.2 name error for ml.example: needs both records
    try zone.nsec("b.example", "ns1.example", &.{ .ns, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.none, denial.nameError(wire("ml.example")));
    try zone.nsec("example", "a.example", &.{ .ns, .soa, .mx, .rrsig, .nsec, .dnskey });
    try std.testing.expectEqual(Proof.proven, denial.nameError(wire("ml.example")));
    // B.3 no data for ns1.example MX
    try std.testing.expectEqual(Proof.none, denial.noData(wire("ns1.example"), .mx));
    try zone.nsec("ns1.example", "ns2.example", &.{ .a, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.proven, denial.noData(wire("ns1.example"), .mx));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("ns1.example"), .a));
    // B.5 referral to the unsigned zone b.example
    try std.testing.expectEqual(Proof.proven, denial.noData(wire("b.example"), .ds));
    try std.testing.expectEqual(Delegation.insecure, denial.delegation(wire("b.example")));
    // B.6 wildcard expansion for a.z.w.example MX
    try zone.nsec("x.y.w.example", "xx.example", &.{ .mx, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.proven, denial.noCloserMatch(wire("a.z.w.example"), 2));
    try std.testing.expectEqual(Proof.none, denial.noCloserMatch(wire("a.z.w.example"), 1));
    // B.7 wildcard no data for a.z.w.example AAAA
    try std.testing.expectEqual(Proof.none, denial.noData(wire("a.z.w.example"), .aaaa));
    try zone.nsec("*.w.example", "x.w.example", &.{ .mx, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.proven, denial.noData(wire("a.z.w.example"), .aaaa));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("a.z.w.example"), .mx));
    // B.8 no data for example DS is an answer of the wrong zone
    try std.testing.expectEqual(Proof.none, denial.noData(wire("example"), .ds));
}

test "NSEC: delegations, DNAME, CNAME, empty non-terminals and the last record" {
    var zone: TestZone = undefined;
    zone.init(wire("example"));
    defer zone.deinit();
    const denial = &zone.denial;

    // The parent side of a delegation says nothing about the child.
    try zone.nsec("example", "sub.example", &.{ .ns, .soa, .rrsig, .nsec });
    try zone.nsec("sub.example", "*.y.example", &.{ .ns, .ds, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.none, denial.nameError(wire("a.sub.example")));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("sub.example"), .a));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("sub.example"), .ds));
    try std.testing.expectEqual(Delegation.unproven, denial.delegation(wire("a.sub.example")));
    try std.testing.expectEqual(Proof.proven, denial.nameError(wire("t.example")));
    try std.testing.expectEqual(Delegation.no_name, denial.delegation(wire("t.example")));

    // y.example exists because of *.y.example.
    try std.testing.expectEqual(Proof.none, denial.nameError(wire("y.example")));
    try std.testing.expectEqual(Proof.proven, denial.noData(wire("y.example"), .a));
    try std.testing.expectEqual(Delegation.no_cut, denial.delegation(wire("y.example")));
    // The wildcard itself has an address.
    try zone.nsec("*.y.example", "z.example", &.{ .a, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.none, denial.nameError(wire("b.y.example")));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("b.y.example"), .a));
    try std.testing.expectEqual(Proof.proven, denial.noData(wire("b.y.example"), .mx));

    // z.example has a DNAME, zz.example is an alias and the last name.
    try zone.nsec("z.example", "zz.example", &.{ .dname, .rrsig, .nsec });
    try zone.nsec("zz.example", "example", &.{ .cname, .rrsig, .nsec });
    try std.testing.expectEqual(Proof.none, denial.nameError(wire("a.z.example")));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("zz.example"), .a));
    try std.testing.expectEqual(Delegation.no_cut, denial.delegation(wire("zz.example")));
    try std.testing.expectEqual(Proof.proven, denial.nameError(wire("zzz.example")));
    // Names outside of the zone
    try std.testing.expectEqual(Proof.none, denial.nameError(wire("zzz")));
    try std.testing.expectEqual(Proof.none, denial.noData(wire("t.example"), .any));
}

/// Hashed names of RFC 5155 Appendix A, salt aabbccdd, 12 iterations.
const h_example = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom";
const h_ns1 = "2t7b4g4vsa5smi47k61mv5bv1a22bojr";
const h_x_y_w = "2vptu5timamqttgl4luu9kg21e0aor3s";
const h_a = "35mthgpgcu1qg68fab165klnsnk3dpvl";
const h_x_w = "b4um86eghhds6nea196smvmlo4ors995";
const h_ai = "gjeqe526plbf1g8mklp59enfd789njgi";
const h_y_w = "ji6neoaepv8b5o6k4ev33abha8ht9fgc";
const h_w = "k8udemvp1j2f7eg6jebps17vp3n8i58h";
const h_hash = "kohar7mbb8dc2ce8a9qvl8hon4k53uhi";
const h_ns2 = "q04jkcevqvmu85r014c7dkba38o0ji5r";
const h_wildcard = "r53bq7cc2uvmubfu5ocmm6pers9tk9en";
const h_xx = "t644ebqk9bibcna874givr6joj62mlhv";

test "NSEC3: examples of RFC 5155 Appendix B" {
    // The zone of the RFC has Opt-Out set everywhere, so denials that rest on
    // a covering record are insecure there; without the flag they are proven.
    inline for (.{ .{ 1, Proof.insecure }, .{ 0, Proof.proven } }) |case| {
        const flags, const covered = case;
        var zone: TestZone = undefined;
        zone.init(wire("example"));
        defer zone.deinit();
        const denial = &zone.denial;

        // B.1 name error for a.c.x.w.example: needs all three records
        try zone.nsec3(h_example, h_ns1, flags, &.{ .mx, .dnskey, .ns, .soa, .rrsig });
        try zone.nsec3(h_x_w, h_ai, flags, &.{ .mx, .rrsig });
        try std.testing.expectEqual(Proof.none, denial.nameError(wire("a.c.x.w.example")));
        try zone.nsec3(h_a, h_x_w, flags, &.{ .ns, .ds, .rrsig });
        try std.testing.expectEqual(covered, denial.nameError(wire("a.c.x.w.example")));
        // B.2 no data for ns1.example MX
        try zone.nsec3(h_ns1, h_x_y_w, flags, &.{ .a, .rrsig });
        try std.testing.expectEqual(Proof.proven, denial.noData(wire("ns1.example"), .mx));
        try std.testing.expectEqual(Proof.none, denial.noData(wire("ns1.example"), .a));
        // B.2.1 no data for the empty non-terminal y.w.example
        try zone.nsec3(h_y_w, h_w, flags, &.{});
        try std.testing.expectEqual(Proof.proven, denial.noData(wire("y.w.example"), .a));
        try std.testing.expectEqual(Delegation.no_cut, denial.delegation(wire("y.w.example")));
        // B.3 referral to the unsigned zone c.example
        try std.testing.expectEqual(
            if (flags == 1) Delegation.insecure else Delegation.no_name,
            denial.delegation(wire("c.example")),
        );
        // B.4 wildcard expansion for a.z.w.example MX
        try std.testing.expectEqual(Proof.none, denial.noCloserMatch(wire("a.z.w.example"), 2));
        try zone.nsec3(h_ns2, h_wildcard, flags, &.{ .a, .rrsig });
        try std.testing.expectEqual(covered, denial.noCloserMatch(wire("a.z.w.example"), 2));
        // B.5 wildcard no data for a.z.w.example AAAA
        try zone.nsec3(h_w, h_hash, flags, &.{});
        try std.testing.expectEqual(Proof.none, denial.noData(wire("a.z.w.example"), .aaaa));
        try zone.nsec3(h_wildcard, h_xx, flags, &.{ .mx, .rrsig });
        try std.testing.expectEqual(covered, denial.noData(wire("a.z.w.example"), .aaaa));
        try std.testing.expectEqual(Proof.none, denial.noData(wire("a.z.w.example"), .mx));
        // B.6 no data for example DS is an answer of the wrong zone
        try std.testing.expectEqual(Proof.none, denial.noData(wire("example"), .ds));
        // a.example is a signed delegation: nothing about the names below it.
        try std.testing.expectEqual(Proof.none, denial.nameError(wire("b.a.example")));
        try std.testing.expectEqual(Proof.none, denial.noData(wire("a.example"), .a));
        try std.testing.expectEqual(Delegation.unproven, denial.delegation(wire("a.example")));
        // The last record covers the hashes before the first one.
        try zone.nsec3(h_xx, h_example, flags, &.{.a});
        try std.testing.expect(denial.nsec3Covering(wire("xx.example")) == null);
    }
}

test "Denial.add rejects malformed records" {
    var zone: TestZone = undefined;
    zone.init(wire("example"));
    defer zone.deinit();

    const next = comptime wire("ns1.example");
    // Compressed next name, names of another zone, broken bitmaps
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.example"), .nsec, "\xc0\x00\x00\x01\x20"));
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.other"), .nsec, next));
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.example"), .nsec, wire("ns1.other")));
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.example"), .nsec, next ++ "\x00"));
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.example"), .nsec, next ++ "\x00\x02\x20"));
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.example"), .nsec, next ++ "\x01\x01\x20\x00\x01\x20"));
    try std.testing.expectError(error.InvalidData, zone.add(wire("b.example"), .a, "\x7f\x00\x00\x01"));
    // Hash that is too short, and an owner two labels below the zone
    try std.testing.expectError(error.InvalidData, zone.add(wire("0p9mhave.example"), .nsec3, "\x01\x00\x00\x00\x00\x14" ++ "h" ** 20));
    try std.testing.expectError(error.InvalidData, zone.add(wire(h_ns1 ++ ".w.example"), .nsec3, "\x01\x00\x00\x00\x00\x14" ++ "h" ** 20));
    try std.testing.expectEqual(@as(usize, 0), zone.denial.nsecs.items.len + zone.denial.nsec3s.items.len);

    // Other parameters than in the first record
    try zone.nsec3(h_example, h_ns1, 0, &.{.soa});
    try std.testing.expectError(error.InvalidData, zone.add(wire(h_ns1 ++ ".example"), .nsec3, "\x01\x00\x00\x00\x00\x14" ++ "h" ** 20));

    // A compressed owner is read in full: "ns2" and then "example".
    const message = comptime wire("example") ++ "\x03ns2\xc0\x00\x00\x2f\x00\x01\x00\x00\x0e\x10\x00\x09" ++ wire("example");
    try zone.denial.add(try ResourceRecord.parse(message, 9), message);
    try std.testing.expectEqualStrings(wire("ns2.example"), zone.denial.nsecs.items[0].owner);
}

test "NSEC3 with too many iterations or an unknown hash proves nothing" {
    var zone: TestZone = undefined;
    zone.init(wire("example"));
    defer zone.deinit();
    try zone.add(wire(h_example ++ ".example"), .nsec3, "\x01\x00\x00\x97\x00\x14" ++ "h" ** 20);
    try zone.add(wire(h_example ++ ".example"), .nsec3, "\x02\x00\x00\x00\x00\x14" ++ "h" ** 20);
    try std.testing.expectEqual(Proof.insecure, zone.denial.nameError(wire("a.example")));
    try std.testing.expectEqual(Proof.insecure, zone.denial.noData(wire("a.example"), .a));
    try std.testing.expectEqual(Delegation.insecure, zone.denial.delegation(wire("a.example")));
}
