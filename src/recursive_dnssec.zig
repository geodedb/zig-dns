// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Chain of trust of the recursive resolver (RFC 4035 Section 5).
//!
//! Starting from the trust anchors, `Chain` follows DS and DNSKEY records down
//! to the zone that signed a reply. Data below a trust anchor without a valid
//! signature is bogus, unless the chain proves that a zone on the way is
//! delegated without DNSSEC.
//!
//! Names are canonical: uncompressed wire format in lower case.

const std = @import("std");
const dnssec_mod = @import("dnssec");
const message_mod = @import("message");
const name_mod = @import("name");
const record_mod = @import("record");
const types_mod = @import("types");

const Allocator = std.mem.Allocator;
const Name = name_mod.Name;
const Type = types_mod.Type;
const ResourceRecord = record_mod.ResourceRecord;
const DnskeyData = ResourceRecord.DnskeyData;
const DsData = ResourceRecord.DsData;
const Validator = dnssec_mod.Validator;
const Status = dnssec_mod.ValidationResult;
const Denial = dnssec_mod.denial.Denial;
const Proof = dnssec_mod.denial.Proof;
const canonicalName = dnssec_mod.canonicalName;
const isBelow = dnssec_mod.denial.isBelow;
const labelCount = dnssec_mod.denial.labelCount;
const parent = dnssec_mod.denial.parent;

/// Signatures checked during one resolution. A reply can combine many keys
/// and signatures; when the limit is reached, nothing more is accepted.
const max_signature_checks = 128;

/// Records of one section that are looked at. Replies with more are bogus.
const max_section_records = 256;

/// Source of the DS and DNSKEY records.
pub const Fetcher = struct {
    context: *anyopaque,
    /// Reply to a question, allocated with the given allocator. Null if there
    /// is none within the limits of the resolution, or if it has an error code.
    fetch: *const fn (context: *anyopaque, name: []const u8, qtype: Type, allocator: Allocator) error{OutOfMemory}!?[]const u8,
};

/// DnssecLookupFailed: there is no reply with the DS or DNSKEY records that are
/// needed, so nothing can be said about the data. It must not be used, because
/// everyone who can suppress a reply can cause this.
pub const Error = error{ OutOfMemory, DnssecLookupFailed };

/// What a reply says about the name asked.
pub const ReplyKind = enum { answer, alias, no_name, no_data };

/// The weaker one of two results; the first may be missing.
pub fn weakest(a: ?Status, b: Status) Status {
    const rank = std.enums.directEnumArray(Status, u8, 0, .{ .secure = 0, .insecure = 1, .indeterminate = 2, .bogus = 3 });
    const first = a orelse return b;
    return if (rank[@intFromEnum(first)] > rank[@intFromEnum(b)]) first else b;
}

const Key = struct { data: DnskeyData, tag: u16 };

const Zone = struct {
    name: []const u8,
    keys: []const Key,
    /// Whether `keys` has all keys of the zone, not only its trust anchors.
    complete: bool,
};

/// Where a name is.
const Location = union(enum) {
    /// In a zone whose keys are known
    secure: *Zone,
    /// Below a delegation without DNSSEC, or outside of all trust anchors
    insecure,
    /// The chain of trust is broken.
    bogus,
    /// There is no usable trust anchor.
    indeterminate,
};

const Item = struct { rr: ResourceRecord, owner: []const u8 };
const Section = []const Item;

const Reply = struct {
    message: []const u8,
    answer: Section,
    authority: Section,
};

pub const Chain = struct {
    /// For everything that lives as long as the chain. Nothing is freed.
    arena: Allocator,
    validator: Validator,
    anchors: []const Anchor,
    fetcher: Fetcher,
    locations: std.StringHashMapUnmanaged(Location) = .empty,
    checks_left: usize = max_signature_checks,

    const Self = @This();
    const Anchor = struct { zone: []const u8, data: Validator.TrustAnchor };

    /// `arena` must be an arena allocator. The trust anchors must stay valid.
    pub fn init(
        arena: Allocator,
        trust_anchors: []const Validator.TrustAnchor,
        fetcher: Fetcher,
    ) error{ OutOfMemory, InvalidTrustAnchor }!Self {
        const anchors = try arena.alloc(Anchor, trust_anchors.len);
        for (trust_anchors, anchors) |anchor, *out| {
            var buf: [name_mod.max_name_length]u8 = undefined;
            const name = Name.encodeBuf(anchor.zone, &buf) catch return error.InvalidTrustAnchor;
            var canonical: [255]u8 = undefined;
            const zone = canonicalName(&canonical, name, null) catch return error.InvalidTrustAnchor;
            out.* = .{ .zone = try arena.dupe(u8, zone), .data = anchor };
        }
        return .{ .arena = arena, .validator = Validator.init(arena), .anchors = anchors, .fetcher = fetcher };
    }

    /// Validate the part of `message` that is about `name`: its records, its
    /// alias, or the proof that it or its records do not exist.
    pub fn validate(self: *Self, message: []const u8, name: Name, qtype: Type, kind: ReplyKind) Error!Status {
        var buf: [255]u8 = undefined;
        const owner = try self.arena.dupe(u8, canonicalName(&buf, name, null) catch return .bogus);
        const reply = try self.read(message) orelse return .bogus;
        switch (kind) {
            .alias => return self.rrsetStatus(reply, owner, .cname),
            .answer => {
                var status: ?Status = null;
                for (reply.answer, 0..) |item, i| {
                    if (!std.mem.eql(u8, item.owner, owner) or item.rr.rtype == .rrsig) continue;
                    if (has(reply.answer[0..i], owner, item.rr.rtype)) continue;
                    status = weakest(status, try self.rrsetStatus(reply, owner, item.rr.rtype));
                    if (status == .bogus) return .bogus;
                }
                // Signatures on their own cannot be validated.
                return status orelse .indeterminate;
            },
            .no_name, .no_data => {
                for (reply.authority, 0..) |item, i| {
                    if (item.rr.rtype != .nsec and item.rr.rtype != .nsec3) continue;
                    if (has(reply.authority[0..i], item.owner, item.rr.rtype)) continue;
                    var signers = Signers{ .reply = reply, .section = reply.authority, .owner = item.owner, .rtype = item.rr.rtype };
                    while (signers.next()) |signer| {
                        if (!isBelow(owner, signer)) continue;
                        const zone = try self.zoneNamed(signer) orelse continue;
                        const denial = try self.denialOf(reply, zone);
                        const proof = if (kind == .no_name) denial.nameError(owner) else denial.noData(owner, qtype);
                        switch (proof) {
                            .proven => return .secure,
                            .insecure => return .insecure,
                            .none => {},
                        }
                    }
                }
                return self.statusWithoutProof(owner, qtype);
            },
        }
    }

    /// Status of the RRset of `owner` in the answer section.
    fn rrsetStatus(self: *Self, reply: Reply, owner: []const u8, rtype: Type) Error!Status {
        // An alias made from a DNAME record is not signed; the DNAME is.
        if (rtype == .cname) {
            if (try self.dnameOf(reply, owner)) |dname| return self.rrsetStatus(reply, dname, .dname);
        }
        var signers = Signers{ .reply = reply, .section = reply.answer, .owner = owner, .rtype = rtype };
        while (signers.next()) |signer| {
            // DS records belong to the parent zone.
            if (rtype == .ds and std.mem.eql(u8, signer, owner)) continue;
            const zone = try self.zoneNamed(signer) orelse continue;
            switch (try self.rrsetProof(reply, reply.answer, owner, rtype, zone)) {
                .proven => return .secure,
                .insecure => return .insecure,
                .none => {},
            }
        }
        return self.statusWithoutProof(owner, rtype);
    }

    /// Status of data that no key proves: bogus if it should be signed.
    fn statusWithoutProof(self: *Self, owner: []const u8, rtype: Type) Error!Status {
        return switch (try self.locate(if (rtype == .ds) parent(owner) else owner)) {
            .secure, .bogus => .bogus,
            .insecure => .insecure,
            .indeterminate => .indeterminate,
        };
    }

    /// Whether `zone` signed the RRset, and if it comes from a wildcard, that
    /// the reply proves that there is no closer match (RFC 4035 Section 5.3.4).
    fn rrsetProof(self: *Self, reply: Reply, section: Section, owner: []const u8, rtype: Type, zone: *Zone) Error!Proof {
        var set: std.ArrayList(ResourceRecord) = .empty;
        for (section) |item| {
            if (item.rr.rtype == rtype and std.mem.eql(u8, item.owner, owner)) try set.append(self.arena, item.rr);
        }
        const wildcard: usize = @intFromBool(std.mem.startsWith(u8, owner, "\x01*"));
        const labels = labelCount(owner) - wildcard;

        for (section) |item| {
            if (item.rr.rtype != .rrsig or !std.mem.eql(u8, item.owner, owner)) continue;
            const sig = item.rr.parseRRSIG(reply.message) catch continue;
            if (sig.type_covered != rtype) continue;
            var buf: [255]u8 = undefined;
            const signer = canonicalName(&buf, sig.signer, reply.message) catch continue;
            if (!std.mem.eql(u8, signer, zone.name)) continue;
            if (!try self.verify(zone, sig, set.items, reply.message)) continue;
            if (sig.labels == labels) return .proven;
            switch (rtype) {
                // These describe the owner itself and never come from a wildcard.
                .nsec, .nsec3, .ds, .dnskey, .dname => continue,
                else => {},
            }
            const denial = try self.denialOf(reply, zone);
            return denial.noCloserMatch(owner, sig.labels);
        }
        return .none;
    }

    /// Whether one of the keys of `zone` made this signature.
    fn verify(self: *Self, zone: *Zone, sig: ResourceRecord.RrsigData, set: []const ResourceRecord, message: []const u8) Error!bool {
        if (try self.verifyWith(zone.keys, sig, set, message)) return true;
        if (zone.complete) return false;
        zone.complete = true;
        zone.keys = try self.fetchKeys(zone.name, &.{}, zone.keys) orelse return false;
        return self.verifyWith(zone.keys, sig, set, message);
    }

    fn verifyWith(self: *Self, keys: []const Key, sig: ResourceRecord.RrsigData, set: []const ResourceRecord, message: []const u8) error{OutOfMemory}!bool {
        for (keys) |key| {
            if (key.tag != sig.key_tag or key.data.algorithm != sig.algorithm) continue;
            if (self.checks_left == 0) return false;
            self.checks_left -= 1;
            const valid = self.validator.verifyRrsigInMessage(sig, set, key.data, message) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => false,
            };
            if (valid) return true;
        }
        return false;
    }

    /// The NSEC and NSEC3 records in the authority section that `zone` signed.
    fn denialOf(self: *Self, reply: Reply, zone: *Zone) Error!Denial {
        var denial = Denial.init(self.arena, zone.name);
        for (reply.authority, 0..) |item, i| {
            const rtype = item.rr.rtype;
            if (rtype != .nsec and rtype != .nsec3) continue;
            if (has(reply.authority[0..i], item.owner, rtype)) continue;
            if (try self.rrsetProof(reply, reply.authority, item.owner, rtype, zone) != .proven) continue;
            for (reply.authority[i..]) |member| {
                if (member.rr.rtype != rtype or !std.mem.eql(u8, member.owner, item.owner)) continue;
                denial.add(member.rr, reply.message) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    // A record that proves nothing
                    error.InvalidData => {},
                };
            }
        }
        return denial;
    }

    /// Owner of the DNAME record that the alias of `owner` is made from.
    fn dnameOf(self: *Self, reply: Reply, owner: []const u8) error{OutOfMemory}!?[]const u8 {
        var target: ?[]const u8 = null;
        for (reply.answer) |item| {
            if (item.rr.rtype != .cname or !std.mem.eql(u8, item.owner, owner)) continue;
            if (target != null) return null;
            target = try self.targetOf(item.rr, reply.message) orelse return null;
        }
        for (reply.answer) |item| {
            if (item.rr.rtype != .dname or item.owner.len >= owner.len or !isBelow(owner, item.owner)) continue;
            const new_suffix = try self.targetOf(item.rr, reply.message) orelse continue;
            const prefix = owner[0 .. owner.len - item.owner.len];
            const alias = target orelse return null;
            if (alias.len == prefix.len + new_suffix.len and
                std.mem.startsWith(u8, alias, prefix) and std.mem.endsWith(u8, alias, new_suffix)) return item.owner;
        }
        return null;
    }

    fn targetOf(self: *Self, rr: ResourceRecord, message: []const u8) error{OutOfMemory}!?[]const u8 {
        var buf: [255]u8 = undefined;
        const name = rr.parseName(message) catch return null;
        return try self.arena.dupe(u8, canonicalName(&buf, name, message) catch return null);
    }

    /// The zone with this name, if the chain of trust leads to it.
    fn zoneNamed(self: *Self, name: []const u8) Error!?*Zone {
        return switch (try self.locate(name)) {
            .secure => |zone| if (std.mem.eql(u8, zone.name, name)) zone else null,
            else => null,
        };
    }

    /// Find the zone that contains `name`, one label after the other.
    fn locate(self: *Self, name: []const u8) Error!Location {
        var suffixes: [128][]const u8 = undefined;
        const count = labelCount(name);
        var rest = name;
        for (0..count + 1) |i| {
            suffixes[count - i] = rest;
            rest = parent(rest);
        }

        var location: Location = if (self.anchors.len == 0) .indeterminate else .insecure;
        for (suffixes[0 .. count + 1]) |suffix| {
            if (self.locations.get(suffix)) |known| {
                location = known;
                continue;
            }
            if (try self.anchoredZone(suffix)) |anchored| {
                location = anchored;
            } else switch (location) {
                .secure => |zone| location = try self.step(zone, suffix),
                else => {},
            }
            try self.locations.put(self.arena, try self.arena.dupe(u8, suffix), location);
        }
        return location;
    }

    /// The zone with trust anchors of its own, if `name` is one.
    fn anchoredZone(self: *Self, name: []const u8) Error!?Location {
        var keys: std.ArrayList(Key) = .empty;
        var ds_records: std.ArrayList(DsData) = .empty;
        var found = false;
        for (self.anchors) |anchor| {
            if (!std.mem.eql(u8, anchor.zone, name)) continue;
            found = true;
            const data = anchor.data.data;
            if (anchor.data.is_dnskey) {
                if (parseKey(data)) |key| try keys.append(self.arena, key);
            } else {
                const ds = DsData{
                    .key_tag = anchor.data.key_tag,
                    .algorithm = anchor.data.algorithm,
                    .digest_type = anchor.data.digest_type orelse continue,
                    .digest = data,
                };
                if (isSupportedDs(ds)) try ds_records.append(self.arena, ds);
            }
        }
        if (!found) return null;
        if (keys.items.len == 0 and ds_records.items.len == 0) return .indeterminate;
        if (ds_records.items.len == 0) return try self.secureZone(name, keys.items, false);
        const all_keys = try self.fetchKeys(name, ds_records.items, keys.items) orelse return .bogus;
        return try self.secureZone(name, all_keys, true);
    }

    fn secureZone(self: *Self, name: []const u8, keys: []const Key, complete: bool) error{OutOfMemory}!Location {
        const zone = try self.arena.create(Zone);
        zone.* = .{ .name = try self.arena.dupe(u8, name), .keys = keys, .complete = complete };
        return .{ .secure = zone };
    }

    /// Whether `name`, one label below a name in `zone`, is in the same zone.
    fn step(self: *Self, zone: *Zone, name: []const u8) Error!Location {
        const message = try self.fetcher.fetch(self.fetcher.context, name, .ds, self.arena) orelse return error.DnssecLookupFailed;
        const reply = try self.read(message) orelse return .bogus;

        if (has(reply.answer, name, .ds)) {
            if (try self.rrsetProof(reply, reply.answer, name, .ds, zone) != .proven) return .bogus;
            var ds_records: std.ArrayList(DsData) = .empty;
            for (reply.answer) |item| {
                if (item.rr.rtype != .ds or !std.mem.eql(u8, item.owner, name)) continue;
                const ds = item.rr.parseDS() catch return .bogus;
                if (isSupportedDs(ds)) try ds_records.append(self.arena, ds);
            }
            // Without a supported algorithm the zone counts as unsigned
            // (RFC 4035 Section 5.2, RFC 6840 Section 5.2).
            if (ds_records.items.len == 0) return .insecure;
            const keys = try self.fetchKeys(name, ds_records.items, &.{}) orelse return .bogus;
            return self.secureZone(name, keys, true);
        }

        // A name with an alias is not a zone cut.
        if (has(reply.answer, name, .cname)) {
            const proof = if (try self.dnameOf(reply, name)) |dname|
                try self.rrsetProof(reply, reply.answer, dname, .dname, zone)
            else
                try self.rrsetProof(reply, reply.answer, name, .cname, zone);
            return switch (proof) {
                .proven => .{ .secure = zone },
                .insecure => .insecure,
                .none => .bogus,
            };
        }

        const denial = try self.denialOf(reply, zone);
        return switch (denial.delegation(name)) {
            .no_cut, .no_name => .{ .secure = zone },
            .insecure => .insecure,
            .unproven => .bogus,
        };
    }

    /// The keys of a zone, if its DNSKEY RRset is signed by a key that one of
    /// `ds_records` describes or that is in `trusted` (RFC 4035 Section 5.2).
    fn fetchKeys(self: *Self, zone_name: []const u8, ds_records: []const DsData, trusted: []const Key) Error!?[]const Key {
        const message = try self.fetcher.fetch(self.fetcher.context, zone_name, .dnskey, self.arena) orelse return error.DnssecLookupFailed;
        const reply = try self.read(message) orelse return null;

        var keys: std.ArrayList(Key) = .empty;
        var entry_keys: std.ArrayList(Key) = .empty;
        for (reply.answer) |item| {
            if (item.rr.rtype != .dnskey or !std.mem.eql(u8, item.owner, zone_name)) continue;
            const key = parseKey(item.rr.rdata) orelse continue;
            try keys.append(self.arena, key);
            const is_entry = for (ds_records) |ds| {
                if (self.validator.verifyDsMatch(key.data, item.rr.rdata, zone_name, ds) catch false) break true;
            } else for (trusted) |other| {
                if (key.data.flags.raw == other.data.flags.raw and key.data.algorithm == other.data.algorithm and
                    std.mem.eql(u8, key.data.public_key, other.data.public_key)) break true;
            } else false;
            if (is_entry) try entry_keys.append(self.arena, key);
        }
        var zone = Zone{ .name = zone_name, .keys = entry_keys.items, .complete = true };
        if (try self.rrsetProof(reply, reply.answer, zone_name, .dnskey, &zone) != .proven) return null;
        return keys.items;
    }

    /// Records of class IN of a message. Null if it is malformed or too long.
    fn read(self: *Self, message: []const u8) error{OutOfMemory}!?Reply {
        const msg = message_mod.Message.parse(message) catch return null;
        return .{
            .message = message,
            .answer = try self.readSection(msg.answers(), message) orelse return null,
            .authority = try self.readSection(msg.authority(), message) orelse return null,
        };
    }

    fn readSection(self: *Self, records: message_mod.RecordIterator, message: []const u8) error{OutOfMemory}!?Section {
        var iterator = records;
        var items: std.ArrayList(Item) = .empty;
        while (iterator.next() catch return null) |rr| {
            if (rr.class != .in) continue;
            if (items.items.len >= max_section_records) return null;
            var buf: [255]u8 = undefined;
            const owner = canonicalName(&buf, rr.name, message) catch return null;
            try items.append(self.arena, .{ .rr = rr, .owner = try self.arena.dupe(u8, owner) });
        }
        return items.items;
    }
};

/// The names of the zones that signed an RRset, each one once. Only an
/// ancestor of the owner, or the owner itself, counts (RFC 4035 Section 5.3.1).
const Signers = struct {
    reply: Reply,
    section: Section,
    owner: []const u8,
    rtype: Type,
    index: usize = 0,
    /// Bit n is set after the ancestor with n labels was returned.
    seen: u128 = 0,
    buf: [255]u8 = undefined,

    fn next(self: *Signers) ?[]const u8 {
        while (self.index < self.section.len) {
            const item = self.section[self.index];
            self.index += 1;
            if (item.rr.rtype != .rrsig or !std.mem.eql(u8, item.owner, self.owner)) continue;
            const sig = item.rr.parseRRSIG(self.reply.message) catch continue;
            if (sig.type_covered != self.rtype) continue;
            const signer = canonicalName(&self.buf, sig.signer, self.reply.message) catch continue;
            if (!isBelow(self.owner, signer)) continue;
            const bit = @as(u128, 1) << @intCast(labelCount(signer));
            if (self.seen & bit != 0) continue;
            self.seen |= bit;
            return signer;
        }
        return null;
    }
};

fn has(section: Section, owner: []const u8, rtype: Type) bool {
    for (section) |item| {
        if (item.rr.rtype == rtype and std.mem.eql(u8, item.owner, owner)) return true;
    }
    return false;
}

/// Key from DNSKEY RDATA. Null if it must not be used: protocol other than 3,
/// no Zone Key flag (RFC 4034 Section 2.1), or revoked (RFC 5011 Section 2.1).
fn parseKey(rdata: []const u8) ?Key {
    if (rdata.len < 5) return null;
    const key = DnskeyData{
        .flags = .{ .raw = std.mem.readInt(u16, rdata[0..2], .big) },
        .protocol = rdata[2],
        .algorithm = @enumFromInt(rdata[3]),
        .public_key = rdata[4..],
    };
    if (key.protocol != 3 or !key.flags.isZoneKey() or key.flags.isRevoked()) return null;
    if (!isSupportedAlgorithm(key.algorithm)) return null;
    return .{ .data = key, .tag = ResourceRecord.calculateKeyTag(rdata) };
}

fn isSupportedAlgorithm(algorithm: ResourceRecord.DnssecAlgorithm) bool {
    return switch (algorithm) {
        .rsasha256, .rsasha512, .ecdsap256sha256, .ecdsap384sha384, .ed25519 => true,
        else => false,
    };
}

/// SHA-1 digests are not accepted (RFC 8624 Section 3.3).
fn isSupportedDs(ds: DsData) bool {
    return isSupportedAlgorithm(ds.algorithm) and (ds.digest_type == .sha256 or ds.digest_type == .sha384);
}
