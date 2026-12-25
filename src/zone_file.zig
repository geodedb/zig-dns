// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Zone File Parser (RFC 1035 Section 5)
//!
//! Parses BIND-style master zone files. Supports:
//! - Resource record definitions
//! - $ORIGIN directive for default domain
//! - $TTL directive for default TTL
//! - Comments (starting with ;)
//! - Parentheses for multi-line records
//! - @ shorthand for current origin
//! - Relative names (appended to origin)
//!
//! NOT supported: the $INCLUDE directive is rejected explicitly with
//! error.IncludeNotSupported instead of being silently ignored (GAP-0852).

const std = @import("std");

/// Zone file parsing errors
pub const ParseError = error{
    InvalidFormat,
    InvalidTTL,
    InvalidClass,
    InvalidType,
    InvalidRData,
    InvalidName,
    UnterminatedQuote,
    UnterminatedParenthesis,
    UnexpectedEndOfFile,
    InvalidDirective,
    IncludeNotSupported,
    FileNotFound,
    OutOfMemory,
};

/// Resource Record class
pub const Class = enum(u16) {
    in = 1,
    cs = 2,
    ch = 3,
    hs = 4,
    any = 255,

    pub fn fromString(s: []const u8) ?Class {
        if (std.ascii.eqlIgnoreCase(s, "IN")) return .in;
        if (std.ascii.eqlIgnoreCase(s, "CS")) return .cs;
        if (std.ascii.eqlIgnoreCase(s, "CH")) return .ch;
        if (std.ascii.eqlIgnoreCase(s, "HS")) return .hs;
        if (std.ascii.eqlIgnoreCase(s, "ANY")) return .any;
        return null;
    }
};

/// Resource Record type
pub const RecordType = enum(u16) {
    a = 1,
    ns = 2,
    cname = 5,
    soa = 6,
    ptr = 12,
    mx = 15,
    txt = 16,
    aaaa = 28,
    srv = 33,
    dnskey = 48,
    ds = 43,
    rrsig = 46,
    nsec = 47,
    nsec3 = 50,
    nsec3param = 51,
    tlsa = 52,
    caa = 257,
    svcb = 64,
    https = 65,

    _,

    pub fn fromString(s: []const u8) ?RecordType {
        if (std.ascii.eqlIgnoreCase(s, "A")) return .a;
        if (std.ascii.eqlIgnoreCase(s, "NS")) return .ns;
        if (std.ascii.eqlIgnoreCase(s, "CNAME")) return .cname;
        if (std.ascii.eqlIgnoreCase(s, "SOA")) return .soa;
        if (std.ascii.eqlIgnoreCase(s, "PTR")) return .ptr;
        if (std.ascii.eqlIgnoreCase(s, "MX")) return .mx;
        if (std.ascii.eqlIgnoreCase(s, "TXT")) return .txt;
        if (std.ascii.eqlIgnoreCase(s, "AAAA")) return .aaaa;
        if (std.ascii.eqlIgnoreCase(s, "SRV")) return .srv;
        if (std.ascii.eqlIgnoreCase(s, "DNSKEY")) return .dnskey;
        if (std.ascii.eqlIgnoreCase(s, "DS")) return .ds;
        if (std.ascii.eqlIgnoreCase(s, "RRSIG")) return .rrsig;
        if (std.ascii.eqlIgnoreCase(s, "NSEC")) return .nsec;
        if (std.ascii.eqlIgnoreCase(s, "NSEC3")) return .nsec3;
        if (std.ascii.eqlIgnoreCase(s, "NSEC3PARAM")) return .nsec3param;
        if (std.ascii.eqlIgnoreCase(s, "TLSA")) return .tlsa;
        if (std.ascii.eqlIgnoreCase(s, "CAA")) return .caa;
        if (std.ascii.eqlIgnoreCase(s, "SVCB")) return .svcb;
        if (std.ascii.eqlIgnoreCase(s, "HTTPS")) return .https;

        // Try TYPE### format
        if (s.len > 4 and std.ascii.eqlIgnoreCase(s[0..4], "TYPE")) {
            const num = std.fmt.parseInt(u16, s[4..], 10) catch return null;
            return @enumFromInt(num);
        }
        return null;
    }
};

/// Parsed resource record
pub const ResourceRecord = struct {
    /// Owner name (fully qualified)
    name: []const u8,
    /// Record type
    rtype: RecordType,
    /// Record class
    class: Class,
    /// Time to live
    ttl: u32,
    /// Record data (type-specific)
    rdata: RData,

    pub const RData = union(enum) {
        /// A record - IPv4 address
        a: [4]u8,
        /// AAAA record - IPv6 address
        aaaa: [16]u8,
        /// NS, CNAME, PTR, DNAME - domain name
        name: []const u8,
        /// MX record
        mx: struct {
            preference: u16,
            exchange: []const u8,
        },
        /// SOA record
        soa: struct {
            mname: []const u8,
            rname: []const u8,
            serial: u32,
            refresh: u32,
            retry: u32,
            expire: u32,
            minimum: u32,
        },
        /// TXT record - list of strings
        txt: []const []const u8,
        /// SRV record
        srv: struct {
            priority: u16,
            weight: u16,
            port: u16,
            target: []const u8,
        },
        /// CAA record
        caa: struct {
            flags: u8,
            tag: []const u8,
            value: []const u8,
        },
        /// Raw RDATA for unsupported types
        raw: []const u8,
    };

    pub fn deinit(self: *ResourceRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        switch (self.rdata) {
            .name => |n| allocator.free(n),
            .mx => |mx| allocator.free(mx.exchange),
            .soa => |soa| {
                allocator.free(soa.mname);
                allocator.free(soa.rname);
            },
            .txt => |strings| {
                for (strings) |s| allocator.free(s);
                allocator.free(strings);
            },
            .srv => |srv| allocator.free(srv.target),
            .caa => |caa| {
                allocator.free(caa.tag);
                allocator.free(caa.value);
            },
            .raw => |r| allocator.free(r),
            else => {},
        }
    }
};

/// Parsed zone file
pub const Zone = struct {
    allocator: std.mem.Allocator,
    /// Zone origin (e.g., "example.com.")
    origin: []const u8,
    /// Resource records
    records: std.ArrayList(ResourceRecord),

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator) Self {
        return Self{
            .allocator = allocator,
            .origin = "",
            .records = .empty,
        };
    }

    pub fn deinit(self: *Self) void {
        for (self.records.items) |*rr| {
            rr.deinit(self.allocator);
        }
        self.records.deinit(self.allocator);
        if (self.origin.len > 0) {
            self.allocator.free(self.origin);
        }
    }

    /// Get all records of a specific type.
    ///
    /// Returns a heap-allocated slice of ResourceRecord values matching the
    /// given name and record type. The returned records reference the same
    /// underlying data as the zone's record list (rdata, name strings, etc.),
    /// but the slice itself is a new allocation.
    ///
    /// The caller owns the returned slice and must free it with
    /// `allocator.free(result)` when done. The individual ResourceRecord
    /// values should NOT be freed separately -- they are views into the
    /// Zone's internal storage and are freed when the Zone is deinitialized.
    ///
    /// Returns an empty (zero-length) slice when no matching records exist.
    /// Propagates `error.OutOfMemory` if the slice cannot be allocated.
    pub fn getRecords(self: *const Self, name: []const u8, rtype: RecordType) ![]const ResourceRecord {
        // Single pass over the records (previously two full O(N) scans — a
        // count pass plus a collect pass — per lookup; PF-NEW-39 partial #215).
        // The cheap integer rtype compare is checked first so most non-matching
        // records skip the case-insensitive name compare. A full O(1) name
        // index is tracked separately because it must handle records appended
        // after parse (e.g. AXFR streaming).
        var result: std.ArrayList(ResourceRecord) = .empty;
        errdefer result.deinit(self.allocator);
        for (self.records.items) |rr| {
            if (rr.rtype == rtype and std.ascii.eqlIgnoreCase(rr.name, name)) {
                try result.append(self.allocator, rr);
            }
        }

        if (result.items.len == 0) {
            result.deinit(self.allocator);
            return &[_]ResourceRecord{};
        }

        // Heap-allocated slice of matching records (QA-AUDIT-03: not a view,
        // this is a new allocation that the caller must free).
        return result.toOwnedSlice(self.allocator);
    }
};

/// Zone file parser
pub const ZoneParser = struct {
    allocator: std.mem.Allocator,
    /// Current origin
    origin: []const u8,
    /// Default TTL
    default_ttl: u32,
    /// Last seen name (for continuation lines)
    last_name: []const u8,
    /// Current line number
    line_number: usize,

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator) Self {
        return Self{
            .allocator = allocator,
            .origin = "",
            .default_ttl = 86400, // 1 day default
            .last_name = "",
            .line_number = 0,
        };
    }

    pub fn deinit(self: *Self) void {
        if (self.origin.len > 0) {
            self.allocator.free(self.origin);
            self.origin = "";
        }
        if (self.last_name.len > 0) {
            self.allocator.free(self.last_name);
            self.last_name = "";
        }
    }

    /// Parse zone file from string
    pub fn parse(self: *Self, content: []const u8) !Zone {
        var zone = Zone.init(self.allocator);
        errdefer zone.deinit();

        var lines = std.mem.splitScalar(u8, content, '\n');
        // Open parentheses: line ends do not end the record (RFC 1035 Section 5.1)
        var open_parens: usize = 0;
        var continued_line: std.ArrayList(u8) = .empty;
        defer continued_line.deinit(self.allocator);
        // RFC 1035 §5.1: a record whose line begins with blank inherits the
        // previous record's owner name. This signal must be captured from the
        // raw (untrimmed) line BEFORE trimming, or it is lost (MNT-1, #257).
        // For a multi-line ( ... ) record it is the opening line that counts.
        var paren_leading_blank = false;

        while (lines.next()) |raw_line| {
            self.line_number += 1;

            // Remove comments (but not in quoted strings)
            const line = self.stripComment(raw_line);
            const leading_blank = line.len > 0 and (line[0] == ' ' or line[0] == '\t');

            // Skip empty lines
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0) continue;

            if (open_parens == 0) paren_leading_blank = leading_blank;
            const continues = open_parens > 0;
            open_parens = try countOpenParens(trimmed, open_parens);
            if (!continues and open_parens == 0) {
                try self.parseLine(&zone, trimmed, leading_blank);
                continue;
            }

            try continued_line.append(self.allocator, ' ');
            try continued_line.appendSlice(self.allocator, trimmed);
            if (open_parens == 0) {
                try self.parseLine(&zone, continued_line.items, paren_leading_blank);
                continued_line.clearRetainingCapacity();
            }
        }

        if (open_parens > 0) {
            return error.UnterminatedParenthesis;
        }

        if (self.origin.len > 0) {
            zone.origin = try self.allocator.dupe(u8, self.origin);
        }

        return zone;
    }

    /// Parse zone file from file path
    pub fn parseFile(self: *Self, path: []const u8) !Zone {
        // Zig 0.16 file I/O: std.fs.cwd()/readToEndAlloc were replaced by the
        // I/O-based std.Io.Dir.readFileAlloc. (This path was previously
        // uncompiled dead code — only parse() was exercised — so the breakage
        // was dormant.)
        const io = std.Io.Threaded.global_single_threaded.io();
        const content = std.Io.Dir.cwd().readFileAlloc(io, path, self.allocator, .limited(10 * 1024 * 1024)) catch
            return error.FileNotFound;
        defer self.allocator.free(content);

        return self.parse(content);
    }

    fn stripComment(self: *Self, line: []const u8) []const u8 {
        _ = self;
        var in_quote = false;
        for (line, 0..) |c, i| {
            if (c == '"') in_quote = !in_quote;
            if (c == ';' and !in_quote) return line[0..i];
        }
        return line;
    }

    /// The number of parentheses open after `line`, with `open` before it.
    /// Quoted ones do not count, and a quoted string ends on its line.
    fn countOpenParens(line: []const u8, open: usize) !usize {
        var count = open;
        var in_quote = false;
        for (line) |c| switch (c) {
            '"' => in_quote = !in_quote,
            '(' => if (!in_quote) {
                count += 1;
            },
            ')' => if (!in_quote) {
                if (count == 0) return error.UnterminatedParenthesis;
                count -= 1;
            },
            else => {},
        };
        if (in_quote) return error.InvalidRData;
        return count;
    }

    fn parseLine(self: *Self, zone: *Zone, line: []const u8, leading_blank: bool) !void {
        const cleaned = std.mem.trim(u8, line, " \t\r");
        if (cleaned.len == 0) return;

        // Check for directives
        if (cleaned[0] == '$') {
            try self.parseDirective(cleaned);
            return;
        }

        // Parse resource record
        try self.parseResourceRecord(zone, cleaned, leading_blank);
    }

    fn parseDirective(self: *Self, line: []const u8) !void {
        var tokens = Tokenizer.init(line);

        const directive = tokens.next() orelse return error.InvalidDirective;

        if (std.ascii.eqlIgnoreCase(directive, "$ORIGIN")) {
            const origin = tokens.next() orelse return error.InvalidDirective;
            const new_origin = try self.allocator.dupe(u8, origin);
            if (self.origin.len > 0) {
                self.allocator.free(self.origin);
            }
            self.origin = new_origin;
        } else if (std.ascii.eqlIgnoreCase(directive, "$TTL")) {
            const ttl_str = tokens.next() orelse return error.InvalidDirective;
            self.default_ttl = try parseTTL(ttl_str);
        } else if (std.ascii.eqlIgnoreCase(directive, "$INCLUDE")) {
            // $INCLUDE is not supported in this basic implementation.
            // Reject it explicitly instead of silently producing an
            // incomplete zone (GAP-0852, #244).
            return error.IncludeNotSupported;
        } else {
            return error.InvalidDirective;
        }
    }

    fn parseResourceRecord(self: *Self, zone: *Zone, line: []const u8, leading_blank: bool) !void {
        var tokens = Tokenizer.init(line);

        var name: []const u8 = "";
        // makeAbsolute allocates; track ownership so the buffer is freed once
        // it has been duped into the record and last_name (SEC-SR-8). The
        // other branches assign borrowed slices (last_name/origin).
        var name_owned = false;
        var ttl: ?u32 = null;
        var class: Class = .in;
        var rtype: ?RecordType = null;

        // Determine the name
        const first = tokens.next() orelse {
            if (tokens.unterminated_quote) return error.InvalidRData;
            return;
        };

        // RFC 1035 §5.1: a leading-blank line has no owner field — the owner is
        // inherited from the previous record and every token is record data.
        // `leading_blank` comes from the untrimmed source line (MNT-1, #257).
        if (leading_blank) {
            name = self.last_name;
            tokens = Tokenizer.init(line); // first token is data, not an owner
        } else if (std.mem.eql(u8, first, "@")) {
            name = self.origin;
        } else {
            // The first token is the name, even if it reads like another field
            name = try self.makeAbsolute(first);
            name_owned = true;
        }
        defer if (name_owned) self.allocator.free(name);

        // Parse remaining tokens: [TTL] [class] type rdata...
        while (tokens.next()) |token| {
            // Try to parse as TTL
            if (ttl == null) {
                if (parseTTL(token) catch null) |t| {
                    ttl = t;
                    continue;
                }
            }

            // Try to parse as class
            if (Class.fromString(token)) |c| {
                class = c;
                continue;
            }

            // Try to parse as type
            if (RecordType.fromString(token)) |t| {
                rtype = t;
                break;
            }

            return error.InvalidType;
        }

        const record_type = rtype orelse return error.InvalidType;

        // Parse RDATA
        const rdata = try self.parseRData(record_type, &tokens);

        // Create record
        var rr = ResourceRecord{
            .name = "",
            .rtype = record_type,
            .class = class,
            .ttl = ttl orelse self.default_ttl,
            .rdata = rdata,
        };

        {
            errdefer rr.deinit(self.allocator);
            rr.name = try self.allocator.dupe(u8, name);
            try zone.records.append(zone.allocator, rr);
        }

        // Remember last name
        if (name.len > 0 and !std.mem.eql(u8, name, self.last_name)) {
            const new_last_name = try self.allocator.dupe(u8, name);
            if (self.last_name.len > 0) {
                self.allocator.free(self.last_name);
            }
            self.last_name = new_last_name;
        }
    }

    fn parseRData(self: *Self, rtype: RecordType, tokens: *Tokenizer) !ResourceRecord.RData {
        switch (rtype) {
            .a => {
                const addr_str = tokens.next() orelse return error.InvalidRData;
                var addr: [4]u8 = undefined;
                var parts = std.mem.splitScalar(u8, addr_str, '.');
                var i: usize = 0;
                while (parts.next()) |part| {
                    if (i >= 4) return error.InvalidRData;
                    addr[i] = std.fmt.parseInt(u8, part, 10) catch return error.InvalidRData;
                    i += 1;
                }
                if (i != 4) return error.InvalidRData;
                return .{ .a = addr };
            },
            .aaaa => {
                const addr_str = tokens.next() orelse return error.InvalidRData;
                var addr: [16]u8 = undefined;
                // Parse IPv6 address
                const expanded = try expandIPv6(self.allocator, addr_str);
                defer self.allocator.free(expanded);
                var groups = std.mem.splitScalar(u8, expanded, ':');
                var i: usize = 0;
                while (groups.next()) |group| {
                    if (i >= 8) return error.InvalidRData;
                    const val = std.fmt.parseInt(u16, group, 16) catch return error.InvalidRData;
                    addr[i * 2] = @truncate(val >> 8);
                    addr[i * 2 + 1] = @truncate(val & 0xFF);
                    i += 1;
                }
                if (i != 8) return error.InvalidRData;
                return .{ .aaaa = addr };
            },
            .ns, .cname, .ptr => {
                const name = tokens.next() orelse return error.InvalidRData;
                return .{ .name = try self.makeAbsolute(name) };
            },
            .mx => {
                const pref_str = tokens.next() orelse return error.InvalidRData;
                const exchange = tokens.next() orelse return error.InvalidRData;
                const preference = std.fmt.parseInt(u16, pref_str, 10) catch return error.InvalidRData;
                return .{ .mx = .{
                    .preference = preference,
                    .exchange = try self.makeAbsolute(exchange),
                } };
            },
            .soa => {
                const mname = tokens.next() orelse return error.InvalidRData;
                const rname = tokens.next() orelse return error.InvalidRData;
                const serial_str = tokens.next() orelse return error.InvalidRData;
                const refresh_str = tokens.next() orelse return error.InvalidRData;
                const retry_str = tokens.next() orelse return error.InvalidRData;
                const expire_str = tokens.next() orelse return error.InvalidRData;
                const minimum_str = tokens.next() orelse return error.InvalidRData;

                const mname_abs = try self.makeAbsolute(mname);
                errdefer self.allocator.free(mname_abs);
                const rname_abs = try self.makeAbsolute(rname);
                errdefer self.allocator.free(rname_abs);

                return .{ .soa = .{
                    .mname = mname_abs,
                    .rname = rname_abs,
                    .serial = std.fmt.parseInt(u32, serial_str, 10) catch return error.InvalidRData,
                    .refresh = try parseTTL(refresh_str),
                    .retry = try parseTTL(retry_str),
                    .expire = try parseTTL(expire_str),
                    .minimum = try parseTTL(minimum_str),
                } };
            },
            .txt => {
                var strings: std.ArrayList([]const u8) = .empty;
                errdefer {
                    for (strings.items) |s| self.allocator.free(s);
                    strings.deinit(self.allocator);
                }

                while (tokens.next()) |s| {
                    try strings.ensureUnusedCapacity(self.allocator, 1);
                    strings.appendAssumeCapacity(try self.allocator.dupe(u8, s));
                }
                if (tokens.unterminated_quote) return error.InvalidRData;

                return .{ .txt = try strings.toOwnedSlice(self.allocator) };
            },
            .srv => {
                const priority_str = tokens.next() orelse return error.InvalidRData;
                const weight_str = tokens.next() orelse return error.InvalidRData;
                const port_str = tokens.next() orelse return error.InvalidRData;
                const target = tokens.next() orelse return error.InvalidRData;

                return .{ .srv = .{
                    .priority = std.fmt.parseInt(u16, priority_str, 10) catch return error.InvalidRData,
                    .weight = std.fmt.parseInt(u16, weight_str, 10) catch return error.InvalidRData,
                    .port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidRData,
                    .target = try self.makeAbsolute(target),
                } };
            },
            .caa => {
                const flags_str = tokens.next() orelse return error.InvalidRData;
                const tag = tokens.next() orelse return error.InvalidRData;
                const value = tokens.next() orelse return error.InvalidRData;

                const flags = std.fmt.parseInt(u8, flags_str, 10) catch return error.InvalidRData;
                const tag_copy = try self.allocator.dupe(u8, tag);
                errdefer self.allocator.free(tag_copy);

                return .{ .caa = .{
                    .flags = flags,
                    .tag = tag_copy,
                    .value = try self.allocator.dupe(u8, value),
                } };
            },
            else => {
                // Collect remaining tokens as raw data
                var raw: std.ArrayList(u8) = .empty;
                errdefer raw.deinit(self.allocator);

                while (tokens.next()) |t| {
                    if (raw.items.len > 0) try raw.append(self.allocator, ' ');
                    try raw.appendSlice(self.allocator, t);
                }
                if (tokens.unterminated_quote) return error.InvalidRData;

                return .{ .raw = try raw.toOwnedSlice(self.allocator) };
            },
        }
    }

    fn makeAbsolute(self: *Self, name: []const u8) ![]const u8 {
        if (name.len == 0) return error.InvalidName;

        // Already absolute
        if (name[name.len - 1] == '.') {
            return try self.allocator.dupe(u8, name);
        }

        // Append origin
        if (self.origin.len == 0) {
            return try self.allocator.dupe(u8, name);
        }

        var result: std.ArrayList(u8) = .empty;
        errdefer result.deinit(self.allocator);

        try result.appendSlice(self.allocator, name);
        if (self.origin[0] != '.') {
            try result.append(self.allocator, '.');
        }
        try result.appendSlice(self.allocator, self.origin);

        return try result.toOwnedSlice(self.allocator);
    }
};

/// Simple tokenizer for zone file lines
const Tokenizer = struct {
    data: []const u8,
    pos: usize,
    /// Set when next() returned null because of a quote without its partner.
    unterminated_quote: bool = false,

    pub fn init(data: []const u8) Tokenizer {
        return .{ .data = data, .pos = 0 };
    }

    pub fn next(self: *Tokenizer) ?[]const u8 {
        // Skip whitespace. Parentheses only group lines, which is done by now.
        while (self.pos < self.data.len and std.mem.indexOfScalar(u8, " \t()", self.data[self.pos]) != null) {
            self.pos += 1;
        }

        if (self.pos >= self.data.len) return null;

        const start = self.pos;

        // Handle quoted strings
        if (self.data[self.pos] == '"') {
            self.pos += 1;
            while (self.pos < self.data.len and self.data[self.pos] != '"') {
                self.pos += 1;
            }
            if (self.pos >= self.data.len) {
                self.unterminated_quote = true;
                return null;
            }
            self.pos += 1;
            return self.data[start + 1 .. self.pos - 1];
        }

        // Regular token
        while (self.pos < self.data.len and
            self.data[self.pos] != ' ' and
            self.data[self.pos] != '\t' and
            self.data[self.pos] != '(' and
            self.data[self.pos] != ')')
        {
            self.pos += 1;
        }

        return self.data[start..self.pos];
    }
};

/// Parse TTL value with optional suffix (s, m, h, d, w)
fn parseTTL(s: []const u8) ParseError!u32 {
    if (s.len == 0) return error.InvalidTTL;

    // Accumulate in u64 and reject anything exceeding the u32 TTL range so a
    // crafted digit string cannot panic (ReleaseSafe) or silently wrap
    // (ReleaseFast) the TTL / SOA-timer fields.
    const max_ttl = std.math.maxInt(u32);
    var value: u64 = 0;
    var current: u64 = 0;
    // A unit suffix must be preceded by digits, otherwise a bare run of suffix
    // letters (e.g. an owner name like "www") would silently parse as 0 and be
    // mistaken for a TTL field by the record parser (#257-adjacent).
    var saw_digit = false;

    for (s) |c| {
        if (c >= '0' and c <= '9') {
            current = current * 10 + (c - '0');
            if (current > max_ttl) return error.InvalidTTL;
            saw_digit = true;
        } else {
            const multiplier: u64 = switch (c) {
                's', 'S' => 1,
                'm', 'M' => 60,
                'h', 'H' => 3600,
                'd', 'D' => 86400,
                'w', 'W' => 604800,
                else => return error.InvalidTTL,
            };
            if (!saw_digit) return error.InvalidTTL; // suffix with no preceding digits
            value += current * multiplier;
            if (value > max_ttl) return error.InvalidTTL;
            current = 0;
            saw_digit = false;
        }
    }

    const total = value + current;
    if (total > max_ttl) return error.InvalidTTL;
    return @intCast(total);
}

/// Expand IPv6 address (handle :: shorthand)
fn expandIPv6(allocator: std.mem.Allocator, addr: []const u8) ![]u8 {
    // Find ::
    if (std.mem.indexOf(u8, addr, "::")) |pos| {
        // Count groups before and after
        var before: usize = 0;
        var after: usize = 0;

        if (pos > 0) {
            var iter = std.mem.splitScalar(u8, addr[0..pos], ':');
            while (iter.next()) |_| before += 1;
        }

        if (pos + 2 < addr.len) {
            var iter = std.mem.splitScalar(u8, addr[pos + 2 ..], ':');
            while (iter.next()) |_| after += 1;
        }

        // "::" stands for at least one group (RFC 4291 Section 2.2).
        if (before + after > 7) return error.InvalidRData;
        const zeros_needed = 8 - before - after;

        var result: std.ArrayList(u8) = .empty;
        errdefer result.deinit(allocator);

        // Add groups before ::
        if (pos > 0) {
            try result.appendSlice(allocator, addr[0..pos]);
        }

        // Add zeros
        var i: usize = 0;
        while (i < zeros_needed) : (i += 1) {
            if (result.items.len > 0) try result.append(allocator, ':');
            try result.append(allocator, '0');
        }

        // Add groups after ::
        if (pos + 2 < addr.len) {
            try result.append(allocator, ':');
            try result.appendSlice(allocator, addr[pos + 2 ..]);
        }

        return try result.toOwnedSlice(allocator);
    }

    return try allocator.dupe(u8, addr);
}

// ============================================================================
// Tests
// ============================================================================

test "parseTTL basic" {
    try std.testing.expectEqual(@as(u32, 3600), try parseTTL("3600"));
    try std.testing.expectEqual(@as(u32, 3600), try parseTTL("1h"));
    try std.testing.expectEqual(@as(u32, 86400), try parseTTL("1d"));
    try std.testing.expectEqual(@as(u32, 604800), try parseTTL("1w"));
    try std.testing.expectEqual(@as(u32, 90061), try parseTTL("1d1h1m1s"));
    try std.testing.expectEqual(@as(u32, 4294967295), try parseTTL("4294967295")); // u32 max
}

test "parseTTL rejects values overflowing u32 (SEC-SR-4)" {
    // Digit strings beyond u32 max must return InvalidTTL, not panic
    // (ReleaseSafe) or silently wrap (ReleaseFast).
    try std.testing.expectError(error.InvalidTTL, parseTTL("99999999999"));
    try std.testing.expectError(error.InvalidTTL, parseTTL("4294967296")); // u32 max + 1
    // Suffix multiplication must also be overflow-checked.
    try std.testing.expectError(error.InvalidTTL, parseTTL("4294967295w"));
}

test "parseTTL rejects bare unit suffixes (owner names like www)" {
    // A run of suffix letters with no digits must NOT parse as 0, else owner
    // names get mistaken for TTL fields by the record parser (#257-adjacent).
    try std.testing.expectError(error.InvalidTTL, parseTTL("www"));
    try std.testing.expectError(error.InvalidTTL, parseTTL("w"));
    try std.testing.expectError(error.InvalidTTL, parseTTL("hm"));
    // Digits-before-suffix still works, including a legitimate zero.
    try std.testing.expectEqual(@as(u32, 0), try parseTTL("0w"));
    try std.testing.expectEqual(@as(u32, 604800), try parseTTL("1w"));
}

test "Class.fromString" {
    try std.testing.expectEqual(Class.in, Class.fromString("IN").?);
    try std.testing.expectEqual(Class.in, Class.fromString("in").?);
    try std.testing.expect(Class.fromString("XX") == null);
}

test "RecordType.fromString" {
    try std.testing.expectEqual(RecordType.a, RecordType.fromString("A").?);
    try std.testing.expectEqual(RecordType.aaaa, RecordType.fromString("AAAA").?);
    try std.testing.expectEqual(RecordType.mx, RecordType.fromString("MX").?);
    try std.testing.expectEqual(@as(RecordType, @enumFromInt(999)), RecordType.fromString("TYPE999").?);
}

test "Tokenizer basic" {
    var t = Tokenizer.init("foo bar baz");
    try std.testing.expectEqualStrings("foo", t.next().?);
    try std.testing.expectEqualStrings("bar", t.next().?);
    try std.testing.expectEqualStrings("baz", t.next().?);
    try std.testing.expect(t.next() == null);
}

test "Tokenizer quoted" {
    var t = Tokenizer.init("foo \"hello world\" bar");
    try std.testing.expectEqualStrings("foo", t.next().?);
    try std.testing.expectEqualStrings("hello world", t.next().?);
    try std.testing.expectEqualStrings("bar", t.next().?);
}

test "ZoneParser simple A record" {
    const allocator = std.testing.allocator;
    var parser = ZoneParser.init(allocator);
    defer parser.deinit();

    const content =
        \\$ORIGIN example.com.
        \\www IN A 192.168.1.1
    ;

    var zone = try parser.parse(content);
    defer zone.deinit();

    try std.testing.expectEqual(@as(usize, 1), zone.records.items.len);
    const rr = zone.records.items[0];
    try std.testing.expectEqual(RecordType.a, rr.rtype);
    try std.testing.expectEqual([4]u8{ 192, 168, 1, 1 }, rr.rdata.a);
}

test "ZoneParser does not leak explicit owner names (SEC-SR-8)" {
    const allocator = std.testing.allocator;
    var parser = ZoneParser.init(allocator);
    defer parser.deinit();

    // Each explicit owner name goes through makeAbsolute, which allocates;
    // the result must be freed once it has been duped into the record and
    // last_name. The testing allocator fails the test on any leak.
    const content =
        \\$ORIGIN example.com.
        \\www IN A 192.168.1.1
        \\mail IN A 192.168.1.2
        \\ftp IN A 192.168.1.3
    ;

    var zone = try parser.parse(content);
    defer zone.deinit();
    try std.testing.expectEqual(@as(usize, 3), zone.records.items.len);
}

test "GAP-0852: $INCLUDE directive is rejected explicitly" {
    const allocator = std.testing.allocator;
    var parser = ZoneParser.init(allocator);
    defer parser.deinit();

    // $INCLUDE is unsupported; silently ignoring it would yield an
    // incomplete zone. The parser must reject it loudly instead.
    const content =
        \\$ORIGIN example.com.
        \\$INCLUDE other.zone
        \\www IN A 192.168.1.1
    ;

    try std.testing.expectError(error.IncludeNotSupported, parser.parse(content));
}

test "ZoneParser.parseFile type-checks (Zig 0.16 file-I/O guard)" {
    // parseFile touches the real filesystem so it is not exercised by unit
    // tests; reference it so a future std.Io API change cannot silently break
    // this public entry point again (it was dormant-broken once already).
    _ = &ZoneParser.parseFile;
}

test "ZoneParser leading-blank continuation inherits owner (MNT-1, #257)" {
    const allocator = std.testing.allocator;
    var parser = ZoneParser.init(allocator);
    defer parser.deinit();

    // The second record line begins with a tab (no owner field), so per
    // RFC 1035 §5.1 it inherits the previous owner (www). The leading-blank
    // signal is read from the untrimmed source line.
    const content =
        "$ORIGIN example.com.\n" ++
        "www IN A 192.168.1.1\n" ++
        "\tIN A 192.168.1.2\n";

    var zone = try parser.parse(content);
    defer zone.deinit();

    try std.testing.expectEqual(@as(usize, 2), zone.records.items.len);
    try std.testing.expectEqualStrings("www.example.com.", zone.records.items[0].name);
    try std.testing.expectEqualStrings("www.example.com.", zone.records.items[1].name);
    try std.testing.expectEqual([4]u8{ 192, 168, 1, 2 }, zone.records.items[1].rdata.a);
}

test "ZoneParser SOA record" {
    const allocator = std.testing.allocator;
    var parser = ZoneParser.init(allocator);
    defer parser.deinit();

    const content =
        \\$ORIGIN example.com.
        \\$TTL 86400
        \\@ IN SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 86400
    ;

    var zone = try parser.parse(content);
    defer zone.deinit();

    try std.testing.expectEqual(@as(usize, 1), zone.records.items.len);
    const rr = zone.records.items[0];
    try std.testing.expectEqual(RecordType.soa, rr.rtype);
    try std.testing.expectEqual(@as(u32, 2024010101), rr.rdata.soa.serial);
}

test "ZoneParser MX record" {
    const allocator = std.testing.allocator;
    var parser = ZoneParser.init(allocator);
    defer parser.deinit();

    const content =
        \\$ORIGIN example.com.
        \\@ IN MX 10 mail.example.com.
    ;

    var zone = try parser.parse(content);
    defer zone.deinit();

    try std.testing.expectEqual(@as(usize, 1), zone.records.items.len);
    const rr = zone.records.items[0];
    try std.testing.expectEqual(RecordType.mx, rr.rtype);
    try std.testing.expectEqual(@as(u16, 10), rr.rdata.mx.preference);
}

test "QA-AUDIT-03: getRecords returns heap-allocated slice" {
    const allocator = std.testing.allocator;

    // Test 1: Single record
    {
        var parser = ZoneParser.init(allocator);
        defer parser.deinit();

        const content =
            \\$ORIGIN example.com.
            \\www IN A 192.168.1.1
        ;

        var zone = try parser.parse(content);
        defer zone.deinit();

        try std.testing.expectEqual(@as(usize, 1), zone.records.items.len);
        const stored_name = zone.records.items[0].name;

        // getRecords returns a heap-allocated slice that must be freed
        const a_records = try zone.getRecords(stored_name, .a);
        defer allocator.free(a_records);
        try std.testing.expectEqual(@as(usize, 1), a_records.len);

        // Non-matching query returns empty (zero-length) slice, not an error
        const empty = try zone.getRecords("nonexistent.example.com.", .a);
        try std.testing.expectEqual(@as(usize, 0), empty.len);
        // No free needed for the zero-length sentinel slice
    }

    // Test 2: MX record via @
    {
        var parser2 = ZoneParser.init(allocator);
        defer parser2.deinit();

        const content2 =
            \\$ORIGIN example.com.
            \\@ IN MX 10 mail.example.com.
        ;

        var zone2 = try parser2.parse(content2);
        defer zone2.deinit();

        try std.testing.expectEqual(@as(usize, 1), zone2.records.items.len);
        const mx_name = zone2.records.items[0].name;

        const mx_records = try zone2.getRecords(mx_name, .mx);
        defer allocator.free(mx_records);
        try std.testing.expectEqual(@as(usize, 1), mx_records.len);
    }
}

test "expandIPv6" {
    const allocator = std.testing.allocator;

    const result1 = try expandIPv6(allocator, "2001:db8::1");
    defer allocator.free(result1);
    try std.testing.expectEqualStrings("2001:db8:0:0:0:0:0:1", result1);

    const result2 = try expandIPv6(allocator, "::1");
    defer allocator.free(result2);
    try std.testing.expectEqualStrings("0:0:0:0:0:0:0:1", result2);

    const result3 = try expandIPv6(allocator, "2001:db8::");
    defer allocator.free(result3);
    try std.testing.expectEqualStrings("2001:db8:0:0:0:0:0:0", result3);
}

test "SONNY-8428: ZoneParser cleans up on every allocation failure" {
    const content =
        \\$ORIGIN example.com.
        \\@ IN SOA ns1 admin 1 3600 600 86400 300
        \\@ IN NS ns1
        \\ns1 IN A 192.0.2.1
        \\ns1 IN AAAA 2001:db8::1
        \\mail IN MX 10 mail
        \\txt IN TXT "one" "two"
        \\_dns._udp IN SRV 1 2 53 ns1
        \\@ IN CAA 0 issue "ca.example"
        \\raw IN TYPE999 aa bb
        \\$ORIGIN example.org.
        \\www IN CNAME example.com.
    ;
    const Helper = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var parser = ZoneParser.init(allocator);
            defer parser.deinit();
            var zone = try parser.parse(content);
            zone.deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Helper.run, .{});
}

test "SONNY-8428: ZoneParser frees SOA names when a later field is invalid" {
    var parser = ZoneParser.init(std.testing.allocator);
    defer parser.deinit();
    try std.testing.expectError(
        error.InvalidRData,
        parser.parse("example.com. IN SOA ns1.example.com. admin.example.com. x 1 1 1 1"),
    );
}

test "SONNY-8428: ZoneParser frees the last owner name when it equals the origin" {
    var parser = ZoneParser.init(std.testing.allocator);
    defer parser.deinit();
    var zone = try parser.parse(
        \\$ORIGIN example.com.
        \\@ IN A 192.0.2.1
        \\www IN A 192.0.2.2
    );
    defer zone.deinit();
    try std.testing.expectEqual(@as(usize, 2), zone.records.items.len);
}

test "SONNY-8428: expandIPv6 rejects too many groups" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "1:2:3:4:5:6:7:8::9", "::1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8:9::" }) |addr| {
        try std.testing.expectError(error.InvalidRData, expandIPv6(allocator, addr));
    }
    const longest = try expandIPv6(allocator, "1:2:3:4:5:6:7::");
    defer allocator.free(longest);
    try std.testing.expectEqualStrings("1:2:3:4:5:6:7:0", longest);
}

test "SONNY-8428: a lone trailing quote is an error" {
    for ([_][]const u8{
        "\"",
        "$ORIGIN \"",
        "www IN \"",
        "www IN CNAME \"",
        "www IN TYPE999 aa \"",
    }) |content| {
        var parser = ZoneParser.init(std.testing.allocator);
        defer parser.deinit();
        if (parser.parse(content)) |parsed| {
            var zone = parsed;
            zone.deinit();
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "SONNY-8428: an unterminated quoted string is an error" {
    for ([_][]const u8{
        "www.example.com. IN TXT \"abc",
        "www.example.com. IN TXT \"abc\" \"def",
        "www.example.com. IN TXT abc \"",
        "www.example.com. IN CAA 0 issue \"ca.example",
    }) |content| {
        var parser = ZoneParser.init(std.testing.allocator);
        defer parser.deinit();
        if (parser.parse(content)) |parsed| {
            var zone = parsed;
            zone.deinit();
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expectEqual(error.InvalidRData, err);
    }
}

test "SONNY-8428: a line without leading blank starts with its owner" {
    var parser = ZoneParser.init(std.testing.allocator);
    defer parser.deinit();
    var zone = try parser.parse(
        \\$ORIGIN example.com.
        \\10 IN PTR host.example.com.
        \\ns 3600 IN A 192.0.2.1
        \\mx IN 60 A 192.0.2.2
        \\in A 192.0.2.3
        \\  30 A 192.0.2.4
        \\
    );
    defer zone.deinit();

    const Expected = struct { []const u8, RecordType, u32 };
    const expected = [_]Expected{
        .{ "10.example.com.", .ptr, 86400 },
        .{ "ns.example.com.", .a, 3600 },
        .{ "mx.example.com.", .a, 60 },
        .{ "in.example.com.", .a, 86400 },
        .{ "in.example.com.", .a, 30 },
    };
    try std.testing.expectEqual(expected.len, zone.records.items.len);
    for (expected, zone.records.items) |want, rr| {
        try std.testing.expectEqualStrings(want[0], rr.name);
        try std.testing.expectEqual(want[1], rr.rtype);
        try std.testing.expectEqual(want[2], rr.ttl);
    }
}

test "SONNY-8428: unknown fields before the type are an error" {
    for ([_][]const u8{ "www INN A 192.0.2.1\n", "www 60 70 A 192.0.2.1\n", "www IN bogus A 192.0.2.1\n" }) |line| {
        var parser = ZoneParser.init(std.testing.allocator);
        defer parser.deinit();
        if (parser.parse(line)) |parsed| {
            var zone = parsed;
            zone.deinit();
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expectEqual(error.InvalidType, err);
    }
}

test "SONNY-8428: parentheses are blanks, except in quotes" {
    var parser = ZoneParser.init(std.testing.allocator);
    defer parser.deinit();
    var zone = try parser.parse(
        \\$ORIGIN example.com.
        \\@ IN SOA ns host ( 1 2 3 4 5 )
        \\@ IN SOA ns host (6 ; serial (
        \\  7 8
        \\  9 10)
        \\a TXT "one" ( "two" ) "three (" ; not open
        \\b TXT ( "four )"
        \\  "five" )
        \\c A (192.0.2.1)
        \\
    );
    defer zone.deinit();
    const records = zone.records.items;
    try std.testing.expectEqual(@as(usize, 5), records.len);
    try std.testing.expectEqual(@as(u32, 1), records[0].rdata.soa.serial);
    try std.testing.expectEqual(@as(u32, 5), records[0].rdata.soa.minimum);
    try std.testing.expectEqual(@as(u32, 6), records[1].rdata.soa.serial);
    try std.testing.expectEqual(@as(u32, 10), records[1].rdata.soa.minimum);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "one", "two", "three (" }), records[2].rdata.txt);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "four )", "five" }), records[3].rdata.txt);
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 1 }, records[4].rdata.a);
}

test "SONNY-8428: parentheses and quotes must be balanced" {
    const cases = [_]struct { anyerror, []const u8 }{
        .{ error.UnterminatedParenthesis, "a TXT ( one\n" },
        .{ error.UnterminatedParenthesis, "a TXT one )\n" },
        .{ error.InvalidRData, "a TXT ( \"one\n two\" )\n" },
    };
    for (cases) |case| {
        const expected, const text = case;
        var parser = ZoneParser.init(std.testing.allocator);
        defer parser.deinit();
        if (parser.parse(text)) |parsed| {
            var zone = parsed;
            zone.deinit();
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expectEqual(expected, err);
    }
}
