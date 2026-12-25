// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Response Policy Zones (RFC 8646)
//!
//! Implements DNS firewall functionality using RPZ:
//! - Block malicious domains
//! - Redirect queries to safe pages
//! - Passthrough for allowed domains
//! - Local data injection
//! - NXDOMAIN/NODATA responses
//!
//! References:
//! - RFC 8646: Response Policy Zone (RPZ)

const std = @import("std");

/// RPZ action to take for matching queries
pub const RpzAction = enum {
    /// Allow the query (passthrough)
    passthrough,
    /// Return NXDOMAIN
    nxdomain,
    /// Return NODATA (empty response)
    nodata,
    /// Drop the query silently
    drop,
    /// Redirect to specified address
    redirect,
    /// Return local data
    local_data,
    /// Log and allow
    log_only,
};

/// RPZ trigger type
pub const TriggerType = enum {
    /// Query name (QNAME)
    qname,
    /// Response IP address
    response_ip,
    /// Nameserver name
    ns_name,
    /// Nameserver IP
    ns_ip,
    /// Client IP
    client_ip,
};

/// RPZ rule
pub const RpzRule = struct {
    /// Rule name/description
    name: []const u8,
    /// Trigger type
    trigger: TriggerType,
    /// Domain/IP pattern to match
    pattern: []const u8,
    /// Action to take
    action: RpzAction,
    /// Redirect target (for redirect action)
    redirect_target: ?[]const u8 = null,
    /// Local data (for local_data action)
    local_data_a: ?[4]u8 = null,
    local_data_aaaa: ?[16]u8 = null,
    local_data_cname: ?[]const u8 = null,
    /// Rule priority (lower = higher priority)
    priority: u16 = 100,
    /// Is rule enabled
    enabled: bool = true,
    /// Hit count
    hits: u64 = 0,
    /// Log matches
    log_matches: bool = false,
};

/// RPZ match result
pub const MatchResult = struct {
    /// The rule that matched, or a rule named "default" for the default action
    rule: *const RpzRule,
    /// Action to take
    action: RpzAction,
    /// Redirect target if applicable
    redirect_target: ?[]const u8,
    /// Local A record if applicable
    local_a: ?[4]u8,
    /// Local AAAA record if applicable
    local_aaaa: ?[16]u8,
    /// Local CNAME if applicable
    local_cname: ?[]const u8,
};

/// Response Policy Zone
pub const ResponsePolicyZone = struct {
    allocator: std.mem.Allocator,
    /// Zone name
    name: []const u8,
    /// Rules in this zone
    rules: std.ArrayList(RpzRule),
    /// Is zone enabled
    enabled: bool = true,
    /// Zone priority
    priority: u16 = 0,
    /// Action when no rule matches. Anything but passthrough is final: zones
    /// with a lower priority are not asked.
    default_action: RpzAction = .passthrough,
    /// Statistics
    stats: Stats,
    /// Whether `rules` is currently sorted by priority. Set false on append so
    /// the sort is deferred to the next check() instead of running after every
    /// addRule (PF-NEW-34, #223).
    rules_sorted: bool = true,

    const Self = @This();

    pub const Stats = struct {
        /// Total queries checked
        queries_checked: u64 = 0,
        /// Queries that matched rules
        queries_matched: u64 = 0,
        /// Queries blocked (nxdomain/nodata/drop)
        queries_blocked: u64 = 0,
        /// Queries redirected
        queries_redirected: u64 = 0,
        /// Queries allowed (passthrough)
        queries_allowed: u64 = 0,
    };

    pub fn init(allocator: std.mem.Allocator, name: []const u8) Self {
        return Self{
            .allocator = allocator,
            .name = name,
            .rules = .empty,
            .stats = .{},
        };
    }

    pub fn deinit(self: *Self) void {
        self.rules.deinit(self.allocator);
    }

    /// Add a rule to the zone
    pub fn addRule(self: *Self, rule: RpzRule) !void {
        try self.rules.append(self.allocator, rule);
        // Defer the priority sort to the next check() so loading N rules is
        // O(N) appends + one sort, not O(N^2 log N) (PF-NEW-34, #223).
        self.rules_sorted = false;
    }

    fn ensureRulesSorted(self: *Self) void {
        if (self.rules_sorted) return;
        std.mem.sort(RpzRule, self.rules.items, {}, struct {
            fn lessThan(_: void, a: RpzRule, b: RpzRule) bool {
                return a.priority < b.priority;
            }
        }.lessThan);
        self.rules_sorted = true;
    }

    /// Remove a rule by name
    pub fn removeRule(self: *Self, name: []const u8) bool {
        for (self.rules.items, 0..) |rule, i| {
            if (std.mem.eql(u8, rule.name, name)) {
                _ = self.rules.orderedRemove(i);
                return true;
            }
        }
        return false;
    }

    /// Check a query against this zone
    pub fn check(self: *Self, qname: []const u8, trigger: TriggerType) ?MatchResult {
        if (!self.enabled) return null;

        self.stats.queries_checked += 1;
        self.ensureRulesSorted();

        for (self.rules.items) |*rule| {
            if (!rule.enabled) continue;
            if (rule.trigger != trigger) continue;

            if (matchPattern(qname, rule.pattern)) {
                rule.hits += 1;
                self.stats.queries_matched += 1;

                return self.apply(rule);
            }
        }

        return switch (self.default_action) {
            .passthrough => null,
            inline else => |action| self.apply(&struct {
                const rule = RpzRule{ .name = "default", .trigger = .qname, .pattern = "*", .action = action };
            }.rule),
        };
    }

    fn apply(self: *Self, rule: *const RpzRule) MatchResult {
        // Update action-specific stats
        switch (rule.action) {
            .nxdomain, .nodata, .drop => self.stats.queries_blocked += 1,
            .redirect => self.stats.queries_redirected += 1,
            .passthrough, .log_only => self.stats.queries_allowed += 1,
            .local_data => self.stats.queries_allowed += 1,
        }

        return MatchResult{
            .rule = rule,
            .action = rule.action,
            .redirect_target = rule.redirect_target,
            .local_a = rule.local_data_a,
            .local_aaaa = rule.local_data_aaaa,
            .local_cname = rule.local_data_cname,
        };
    }

    /// Get statistics
    pub fn getStats(self: *const Self) Stats {
        return self.stats;
    }
};

/// RPZ Manager - manages multiple RPZ zones
pub const RpzManager = struct {
    allocator: std.mem.Allocator,
    /// Policy zones (sorted by priority)
    zones: std.ArrayList(ResponsePolicyZone),
    /// Global statistics
    stats: GlobalStats,
    /// Whether `zones` is sorted by priority; sort is deferred to check()
    /// instead of after every addZone (PF-NEW-34, #223).
    zones_sorted: bool = true,

    const Self = @This();

    pub const GlobalStats = struct {
        /// Total queries processed
        total_queries: u64 = 0,
        /// Total matches across all zones
        total_matches: u64 = 0,
        /// Queries blocked
        blocked: u64 = 0,
        /// Queries redirected
        redirected: u64 = 0,
        /// Queries allowed
        allowed: u64 = 0,
    };

    pub fn init(allocator: std.mem.Allocator) Self {
        return Self{
            .allocator = allocator,
            .zones = .empty,
            .stats = .{},
        };
    }

    pub fn deinit(self: *Self) void {
        for (self.zones.items) |*zone| {
            zone.deinit();
        }
        self.zones.deinit(self.allocator);
    }

    /// Add a policy zone
    pub fn addZone(self: *Self, zone: ResponsePolicyZone) !void {
        try self.zones.append(self.allocator, zone);
        // Defer the priority sort to the next check() (PF-NEW-34, #223).
        self.zones_sorted = false;
    }

    fn ensureZonesSorted(self: *Self) void {
        if (self.zones_sorted) return;
        std.mem.sort(ResponsePolicyZone, self.zones.items, {}, struct {
            fn lessThan(_: void, a: ResponsePolicyZone, b: ResponsePolicyZone) bool {
                return a.priority < b.priority;
            }
        }.lessThan);
        self.zones_sorted = true;
    }

    /// Check a query against all zones
    pub fn check(self: *Self, qname: []const u8, trigger: TriggerType) ?MatchResult {
        self.stats.total_queries += 1;
        self.ensureZonesSorted();

        for (self.zones.items) |*zone| {
            if (zone.check(qname, trigger)) |result| {
                self.stats.total_matches += 1;

                switch (result.action) {
                    .nxdomain, .nodata, .drop => self.stats.blocked += 1,
                    .redirect => self.stats.redirected += 1,
                    else => self.stats.allowed += 1,
                }

                return result;
            }
        }

        self.stats.allowed += 1;
        return null;
    }

    /// Get a zone by name
    /// Returns an interior pointer into the `zones` ArrayList. The pointer is
    /// invalidated by any subsequent `addZone` (reallocation) or `check` (which
    /// may run the deferred priority sort and reorder the array, INC-1). Use it
    /// before the next such call, or look the zone up again afterwards.
    pub fn getZone(self: *Self, name: []const u8) ?*ResponsePolicyZone {
        for (self.zones.items) |*zone| {
            if (std.mem.eql(u8, zone.name, name)) {
                return zone;
            }
        }
        return null;
    }

    /// Enable/disable a zone
    pub fn setZoneEnabled(self: *Self, name: []const u8, enabled: bool) bool {
        if (self.getZone(name)) |zone| {
            zone.enabled = enabled;
            return true;
        }
        return false;
    }

    /// Get global statistics
    pub fn getStats(self: *const Self) GlobalStats {
        return self.stats;
    }
};

/// Match a domain against a pattern (supports wildcards)
/// Wildcard matching validates domain boundaries to prevent bypasses:
/// - Pattern `*.example.com` matches `www.example.com` but NOT `fakeexample.com`
/// - Pattern `*example.com` (no dot) also validates boundary at the match point
fn matchPattern(domain_raw: []const u8, pattern_raw: []const u8) bool {
    // Normalize FQDN trailing dots (GAP-0855): query names often arrive in
    // FQDN form ("malware.com.") while rules are stored relative
    // ("malware.com"), and vice versa. Strip ONE trailing dot from each side
    // so the forms compare equal. A bare root "." is left intact -- stripping
    // it would yield an empty pattern that matches everything.
    const domain = if (domain_raw.len > 1 and domain_raw[domain_raw.len - 1] == '.')
        domain_raw[0 .. domain_raw.len - 1]
    else
        domain_raw;
    const pattern = if (pattern_raw.len > 1 and pattern_raw[pattern_raw.len - 1] == '.')
        pattern_raw[0 .. pattern_raw.len - 1]
    else
        pattern_raw;

    // Handle wildcard prefix
    if (pattern.len > 0 and pattern[0] == '*') {
        const suffix = pattern[1..];
        if (suffix.len == 0) return true; // Match everything

        // Suffix match with domain boundary validation
        if (domain.len < suffix.len) return false;

        // Check the suffix matches
        if (!std.ascii.eqlIgnoreCase(domain[domain.len - suffix.len ..], suffix)) {
            return false;
        }

        // Validate domain boundary to prevent bypass:
        // - If suffix starts with '.', boundary is implicit
        // - If domain is exactly the suffix length, it's an exact match
        // - Otherwise, the character before the suffix in domain must be '.'
        if (suffix.len > 0 and suffix[0] == '.') {
            return true; // Boundary is implicit in pattern
        }
        if (domain.len == suffix.len) {
            return true; // Exact match
        }
        // Check that there's a domain boundary before the suffix
        return domain[domain.len - suffix.len - 1] == '.';
    }

    // Exact match (case insensitive)
    return std.ascii.eqlIgnoreCase(domain, pattern);
}

/// Create a blocking rule for a domain
pub fn blockDomain(name: []const u8, domain: []const u8) RpzRule {
    return RpzRule{
        .name = name,
        .trigger = .qname,
        .pattern = domain,
        .action = .nxdomain,
    };
}

/// Create a redirect rule
pub fn redirectDomain(name: []const u8, domain: []const u8, target: []const u8) RpzRule {
    return RpzRule{
        .name = name,
        .trigger = .qname,
        .pattern = domain,
        .action = .redirect,
        .redirect_target = target,
    };
}

/// Create a passthrough rule (whitelist)
pub fn allowDomain(name: []const u8, domain: []const u8) RpzRule {
    return RpzRule{
        .name = name,
        .trigger = .qname,
        .pattern = domain,
        .action = .passthrough,
        .priority = 0, // High priority for whitelists
    };
}

// ============================================================================
// Tests
// ============================================================================

test "RpzAction enum" {
    try std.testing.expectEqual(RpzAction.passthrough, RpzAction.passthrough);
    try std.testing.expectEqual(RpzAction.nxdomain, RpzAction.nxdomain);
}

test "matchPattern exact" {
    try std.testing.expect(matchPattern("example.com", "example.com"));
    try std.testing.expect(matchPattern("EXAMPLE.COM", "example.com"));
    try std.testing.expect(!matchPattern("www.example.com", "example.com"));
}

test "matchPattern wildcard" {
    try std.testing.expect(matchPattern("malware.example.com", "*.example.com"));
    try std.testing.expect(matchPattern("anything.example.com", "*.example.com"));
    try std.testing.expect(!matchPattern("example.com", "*.example.com"));
    try std.testing.expect(matchPattern("anything", "*"));
}

test "matchPattern normalizes trailing-dot FQDNs (GAP-0855)" {
    // Rule stored without trailing dot must match FQDN-form query names.
    try std.testing.expect(matchPattern("malware.com.", "malware.com"));
    try std.testing.expect(matchPattern("x.example.com.", "*.example.com"));
    // Rule stored WITH a trailing dot must match relative-form query names.
    try std.testing.expect(matchPattern("malware.com", "malware.com."));
    // Both sides FQDN-form.
    try std.testing.expect(matchPattern("malware.com.", "malware.com."));
    // Boundary bypass still rejected in FQDN form.
    try std.testing.expect(!matchPattern("fakeexample.com.", "*.example.com"));
    try std.testing.expect(!matchPattern("www.malware.com.", "malware.com"));
    // A bare root "." pattern is not stripped to empty: it only matches root.
    try std.testing.expect(matchPattern(".", "."));
    try std.testing.expect(!matchPattern("malware.com", "."));
}

test "matchPattern wildcard boundary prevents bypass (GAP-0048)" {
    // Wildcard *.example.com must NOT match fakeexample.com
    // This is a critical security property: without boundary validation,
    // an attacker could register fakeexample.com to bypass *.example.com blocks
    try std.testing.expect(!matchPattern("fakeexample.com", "*.example.com"));
    try std.testing.expect(!matchPattern("notexample.com", "*.example.com"));

    // But legitimate subdomains MUST match
    try std.testing.expect(matchPattern("sub.example.com", "*.example.com"));
    try std.testing.expect(matchPattern("deep.sub.example.com", "*.example.com"));

    // Pattern without dot after wildcard: *example.com
    // Should still enforce boundary
    try std.testing.expect(!matchPattern("fakeexample.com", "*example.com"));
    try std.testing.expect(matchPattern("sub.example.com", "*example.com"));
}

test "ResponsePolicyZone init/deinit" {
    const allocator = std.testing.allocator;

    var zone = ResponsePolicyZone.init(allocator, "test-zone");
    defer zone.deinit();

    try std.testing.expectEqual(@as(usize, 0), zone.rules.items.len);
}

test "ResponsePolicyZone add rule and check" {
    const allocator = std.testing.allocator;

    var zone = ResponsePolicyZone.init(allocator, "blocklist");
    defer zone.deinit();

    try zone.addRule(blockDomain("block-malware", "malware.com"));
    try zone.addRule(blockDomain("block-bad-wildcard", "*.bad.com"));

    // Should block malware.com
    const result1 = zone.check("malware.com", .qname);
    try std.testing.expect(result1 != null);
    try std.testing.expectEqual(RpzAction.nxdomain, result1.?.action);

    // Should block anything.bad.com
    const result2 = zone.check("anything.bad.com", .qname);
    try std.testing.expect(result2 != null);
    try std.testing.expectEqual(RpzAction.nxdomain, result2.?.action);

    // Should not block good.com
    const result3 = zone.check("good.com", .qname);
    try std.testing.expect(result3 == null);
}

test "addRule keeps rules in priority order regardless of insertion order (GAP-0862)" {
    const allocator = std.testing.allocator;

    var zone = ResponsePolicyZone.init(allocator, "ordering");
    defer zone.deinit();

    // Bulk-add in shuffled priority order.
    const priorities = [_]u16{ 100, 0, 50, 200, 50, 10, 0 };
    for (priorities) |prio| {
        var rule = blockDomain("rule", "blocked.example");
        rule.priority = prio;
        try zone.addRule(rule);
    }

    // Sorting is deferred to the first check() (PF-NEW-34 lazy sort);
    // trigger it, then the sorted-ascending invariant must hold.
    _ = zone.check("trigger.sort", .qname);
    var prev: u16 = 0;
    for (zone.rules.items) |rule| {
        try std.testing.expect(rule.priority >= prev);
        prev = rule.priority;
    }

    // Match results identical to sorted behavior: the priority-0 allow rule
    // added LAST must still win over the earlier priority-100 block rule.
    var zone2 = ResponsePolicyZone.init(allocator, "ordering2");
    defer zone2.deinit();
    try zone2.addRule(blockDomain("block-all", "*.example.com")); // priority 100
    try zone2.addRule(allowDomain("allow-safe", "safe.example.com")); // priority 0

    const allowed = zone2.check("safe.example.com", .qname);
    try std.testing.expect(allowed != null);
    try std.testing.expectEqual(RpzAction.passthrough, allowed.?.action);

    const blocked = zone2.check("other.example.com", .qname);
    try std.testing.expect(blocked != null);
    try std.testing.expectEqual(RpzAction.nxdomain, blocked.?.action);
}

test "addZone keeps zones in priority order regardless of insertion order (GAP-0862)" {
    const allocator = std.testing.allocator;

    var manager = RpzManager.init(allocator);
    defer manager.deinit();

    // Add the LOW-priority (higher number) zone first.
    var blocklist = ResponsePolicyZone.init(allocator, "blocklist");
    blocklist.priority = 100;
    try blocklist.addRule(blockDomain("block-example", "*.example.com"));
    try manager.addZone(blocklist);

    var whitelist = ResponsePolicyZone.init(allocator, "whitelist");
    whitelist.priority = 0;
    try whitelist.addRule(allowDomain("allow-safe", "safe.example.com"));
    try manager.addZone(whitelist);

    // Whitelist (priority 0) must be consulted first despite being added last.
    const result = manager.check("safe.example.com", .qname);
    try std.testing.expect(result != null);
    try std.testing.expectEqual(RpzAction.passthrough, result.?.action);

    var prev: u16 = 0;
    for (manager.zones.items) |zone| {
        try std.testing.expect(zone.priority >= prev);
        prev = zone.priority;
    }
}

test "RpzManager multiple zones" {
    const allocator = std.testing.allocator;

    var manager = RpzManager.init(allocator);
    defer manager.deinit();

    // Add whitelist zone (higher priority)
    var whitelist = ResponsePolicyZone.init(allocator, "whitelist");
    whitelist.priority = 0;
    try whitelist.addRule(allowDomain("allow-safe", "safe.example.com"));
    try manager.addZone(whitelist);

    // Add blocklist zone (lower priority)
    var blocklist = ResponsePolicyZone.init(allocator, "blocklist");
    blocklist.priority = 100;
    try blocklist.addRule(blockDomain("block-example", "*.example.com"));
    try manager.addZone(blocklist);

    // safe.example.com should be allowed (whitelist matches first)
    const result1 = manager.check("safe.example.com", .qname);
    try std.testing.expect(result1 != null);
    try std.testing.expectEqual(RpzAction.passthrough, result1.?.action);

    // other.example.com should be blocked
    const result2 = manager.check("other.example.com", .qname);
    try std.testing.expect(result2 != null);
    try std.testing.expectEqual(RpzAction.nxdomain, result2.?.action);
}

test "helper functions" {
    const block_rule = blockDomain("test", "bad.com");
    try std.testing.expectEqual(RpzAction.nxdomain, block_rule.action);

    const redirect_rule = redirectDomain("test", "ad.com", "0.0.0.0");
    try std.testing.expectEqual(RpzAction.redirect, redirect_rule.action);

    const allow_rule = allowDomain("test", "good.com");
    try std.testing.expectEqual(RpzAction.passthrough, allow_rule.action);
    try std.testing.expectEqual(@as(u16, 0), allow_rule.priority);
}

test "SONNY-8428: the default action applies when no rule matches" {
    const allocator = std.testing.allocator;
    var zone = ResponsePolicyZone.init(allocator, "allow-list");
    zone.default_action = .nxdomain;
    try zone.addRule(.{ .name = "ours", .trigger = .qname, .pattern = "*.example.com", .action = .passthrough });

    var manager = RpzManager.init(allocator);
    defer manager.deinit();
    try manager.addZone(zone);

    try std.testing.expectEqual(RpzAction.passthrough, manager.check("www.example.com", .qname).?.action);
    const result = manager.check("example.net", .qname).?;
    try std.testing.expectEqual(RpzAction.nxdomain, result.action);
    try std.testing.expectEqual(RpzAction.nxdomain, result.rule.action);
    try std.testing.expectEqual(@as(u64, 1), manager.getStats().blocked);
    try std.testing.expectEqual(@as(u64, 1), manager.getZone("allow-list").?.getStats().queries_blocked);
    // Not a rule match
    try std.testing.expectEqual(@as(u64, 1), manager.getZone("allow-list").?.getStats().queries_matched);
}
