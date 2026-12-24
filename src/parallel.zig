// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Parallel DNS operations using thread-pool scheduling.
//!
//! Provides high-performance parallel implementations of compute-intensive
//! DNS operations: parsing the records of a zone transfer.
//!
//! ## Overview
//!
//! This module enables parallel processing of DNS operations using the
//! thread-pool library. Ideal for DNS servers, resolvers, and applications
//! performing bulk DNS operations.
//!
//! ## Build Configuration
//!
//! Enable: `-Dthread-pool=true` (default)
//! Disable: `-Dthread-pool=false`
//!
//! ## Usage Example
//!
//! ```zig
//! const parallel = @import("parallel.zig");
//!
//! var results: [64]parallel.ParsedRecord = undefined;
//! parallel.parallelZoneRecordParse(allocator, raw_records[0..64], &results);
//! ```
//!
//! ## Performance Thresholds
//!
//! | Operation           | Threshold  | Sequential Below |
//! |---------------------|------------|------------------|
//! | Zone Record Parse   | 64 records | Yes              |

const std = @import("std");
const record = @import("record");
const ResourceRecord = record.ResourceRecord;

const thread_pool_enabled = @import("build_options").thread_pool;
const tp = if (thread_pool_enabled) @import("thread_pool") else struct {};

const MAX_CHUNKS = 64;

/// 0.16.0 shim: std.Thread.Mutex was moved (shared, see src/util/sync.zig).
const Mutex = @import("sync").Mutex;

// ============================================================================
// Global Thread Pool
// ============================================================================

const Pool = if (thread_pool_enabled) tp.ThreadPool else void;
var global_pool: ?Pool = null;
var pool_mutex: Mutex = .{};

pub fn getPool() *Pool {
    if (!thread_pool_enabled) @compileError("getPool requires -Dthread-pool=true; operations use the serial path when disabled");
    pool_mutex.lock();
    defer pool_mutex.unlock();

    if (global_pool == null) {
        global_pool = tp.ThreadPool.init(std.heap.page_allocator, .{}) catch @panic("thread-pool: init failed");
    }
    return &global_pool.?;
}

/// Shut down and release the global thread pool.
///
/// **Must be called** before process exit if `getPool()` was ever invoked,
/// otherwise background threads will leak. Safe to call multiple times or
/// when no pool has been initialized.
///
/// Example:
/// ```zig
/// defer parallel.deinitPool();
/// // ... use parallel operations ...
/// ```
pub fn deinitPool() void {
    if (!thread_pool_enabled) return;
    pool_mutex.lock();
    defer pool_mutex.unlock();

    if (global_pool) |*pool| {
        pool.deinit();
        global_pool = null;
    }
}

/// Returns true if the global thread pool has been initialized.
pub fn isPoolInitialized() bool {
    pool_mutex.lock();
    defer pool_mutex.unlock();

    return global_pool != null;
}

/// Runs every chunk once, in the pool as far as it executes them and in the
/// calling thread otherwise. The pool may take only a part of a batch, and it
/// drops waiting tasks when it is cancelled.
fn runChunks(pool: *tp.ThreadPool, batch: []const tp.BatchTask, chunks: anytype) void {
    // `pool.waitGroup()` would assert that the pool still runs.
    var wg: tp.WaitGroup = .{};
    // After an error the pool has taken no task: all chunks are left.
    _ = pool.submitBatch(batch, .{ .wait_group = &wg }) catch {};
    wg.wait();
    for (chunks) |*chunk| {
        if (!chunk.done) chunk.run();
    }
}

// ============================================================================
// Parallel Zone Record Parsing
// ============================================================================

/// Parsed DNS resource record
pub const ParsedRecord = struct {
    name: []const u8,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata: []const u8,
    valid: bool,
};

/// Context for parallel zone parsing
pub const ZoneParseContext = struct {
    raw_records: []const []const u8,
    results: []ParsedRecord,
    allocator: std.mem.Allocator,
};

/// Chunk context for a single zone-parse chunk
const ZoneParseChunk = struct {
    raw_records: []const []const u8,
    results: []ParsedRecord,
    allocator: std.mem.Allocator,
    done: bool = false,

    fn run(self: *ZoneParseChunk) void {
        for (self.raw_records, 0..) |raw, i| {
            self.results[i] = parseRecord(self.allocator, raw);
        }
        self.done = true;
    }
};

fn zoneParseChunkFn(ctx_ptr: *anyopaque, _: *tp.TaskContext) void {
    const chunk: *ZoneParseChunk = @ptrCast(@alignCast(ctx_ptr));
    chunk.run();
}

/// Parse zone transfer records in parallel.
///
/// Ideal for processing large AXFR/IXFR responses with thousands
/// of resource records.
///
/// Parameters:
/// - allocator: Memory allocator
/// - raw_records: Array of raw wire-format record data
/// - results: Array to store parsed records
///
/// Threshold: Uses parallel processing for 64+ records
pub fn parallelZoneRecordParse(
    allocator: std.mem.Allocator,
    raw_records: []const []const u8,
    results: []ParsedRecord,
) void {
    std.debug.assert(raw_records.len == results.len);

    if (!thread_pool_enabled or raw_records.len < 64) {
        for (raw_records, 0..) |raw, i| {
            results[i] = parseRecord(allocator, raw);
        }
        return;
    }

    const pool = getPool();
    const n_chunks = @min(MAX_CHUNKS, raw_records.len);
    const chunk_size = (raw_records.len + n_chunks - 1) / n_chunks;

    var chunks: [MAX_CHUNKS]ZoneParseChunk = undefined;
    var tasks: [MAX_CHUNKS]tp.BatchTask = undefined;
    var n: usize = 0;

    var offset: usize = 0;
    while (offset < raw_records.len) : (n += 1) {
        const end = @min(offset + chunk_size, raw_records.len);
        chunks[n] = .{
            .raw_records = raw_records[offset..end],
            .results = results[offset..end],
            .allocator = allocator,
        };
        tasks[n] = .{ .task_fn = zoneParseChunkFn, .ctx = &chunks[n] };
        offset = end;
    }

    runChunks(pool, tasks[0..n], chunks[0..n]);
}

fn parseRecord(allocator: std.mem.Allocator, raw: []const u8) ParsedRecord {
    _ = allocator;
    // Parse wire-format DNS resource record using the record module.
    // Each raw slice is a standalone record (as received in zone transfers).
    const rr = ResourceRecord.parse(raw, 0) catch {
        return .{
            .name = "",
            .rtype = 0,
            .rclass = 0,
            .ttl = 0,
            .rdata = "",
            .valid = false,
        };
    };

    return .{
        .name = rr.name.labels,
        .rtype = rr.rtype.toInt(),
        .rclass = rr.class.toInt(),
        .ttl = rr.ttl,
        .rdata = rr.rdata,
        .valid = true,
    };
}

// ============================================================================
// Tests
// ============================================================================

test "parallel zone record parse" {
    const allocator = std.testing.allocator;
    var raw_records: [100][]const u8 = undefined;
    var results: [100]ParsedRecord = undefined;

    // Create minimal valid records
    const record_data = [_]u8{0} ** 12 ++ [_]u8{ 'r', 'd', 'a', 't', 'a' };
    for (&raw_records) |*r| {
        r.* = &record_data;
    }

    parallelZoneRecordParse(allocator, &raw_records, &results);

    for (results) |result| {
        try std.testing.expect(result.valid);
    }
}

test "parallel zone record parse - empty input" {
    const allocator = std.testing.allocator;
    var raw_records: [0][]const u8 = undefined;
    var results: [0]ParsedRecord = undefined;

    parallelZoneRecordParse(allocator, &raw_records, &results);
}

test "parallel zone record parse - invalid records" {
    const allocator = std.testing.allocator;
    var raw_records: [64][]const u8 = undefined;
    var results: [64]ParsedRecord = undefined;

    // Short records that should fail validation
    const short_record = [_]u8{0} ** 8;
    for (&raw_records) |*r| {
        r.* = &short_record;
    }

    parallelZoneRecordParse(allocator, &raw_records, &results);

    for (results) |result| {
        try std.testing.expect(!result.valid);
    }
}

test "SONNY-4867 serial operations above every dispatch threshold never initialize a pool" {
    if (thread_pool_enabled) return;
    deinitPool();
    try std.testing.expect(!isPoolInitialized());

    const raw = [_]u8{0} ** 12;
    const records = [_][]const u8{&raw} ** 64;
    var parsed: [64]ParsedRecord = undefined;
    parallelZoneRecordParse(std.testing.allocator, &records, &parsed);
    for (parsed) |result| try std.testing.expect(result.valid);

    try std.testing.expect(!isPoolInitialized());
    deinitPool();
    try std.testing.expect(!isPoolInitialized());
}

test "pool lifecycle - init and deinit" {
    if (!thread_pool_enabled) {
        deinitPool();
        try std.testing.expect(!isPoolInitialized());
        return;
    }
    // Exercise the init path via getPool()
    _ = getPool();
    try std.testing.expect(isPoolInitialized());

    // Deinit should succeed
    deinitPool();
    try std.testing.expect(!isPoolInitialized());

    // Double deinit should be safe (no-op)
    deinitPool();
    try std.testing.expect(!isPoolInitialized());

    // Re-init after deinit should work
    _ = getPool();
    try std.testing.expect(isPoolInitialized());
    deinitPool();
}

// Every item is processed exactly once, whatever the pool does with a batch.

const max_items = 1025;
const item_counts = [_]usize{ 1, 63, 64, 65, 127, 129, 1000, max_items };

/// Keeps the only worker of a test pool busy until the batch under test was
/// submitted or, with `cancelled`, until it was cancelled.
const Gate = struct {
    pool: *tp.ThreadPool,
    cancelled: bool,
    entered: std.atomic.Value(bool) = .init(false),

    fn hold(ctx_ptr: *anyopaque, _: *tp.TaskContext) void {
        const self: *Gate = @ptrCast(@alignCast(ctx_ptr));
        self.entered.store(true, .release);
        while (true) {
            const stats = self.pool.statsSnapshot();
            if (if (self.cancelled) stats.cancelled > 0 else stats.submitted > 1) return;
            std.Thread.yield() catch {};
        }
    }

    fn cancel(self: *Gate) void {
        while (self.pool.statsSnapshot().submitted < 2) std.Thread.yield() catch {};
        self.pool.shutdown(.cancel_pending, null) catch {};
    }
};

/// Runs `check` with every item count, then with a pool that takes only one
/// task of the batch, one that cancels the batch and one that is shut down.
fn checkEveryItem(check: *const fn (len: usize) anyerror!void) !void {
    if (comptime !thread_pool_enabled) return error.SkipZigTest;
    defer deinitPool();
    for (item_counts) |len| {
        errdefer std.debug.print("item count {d}\n", .{len});
        try check(len);
    }
    for ([_]bool{ false, true }) |cancelled| {
        errdefer std.debug.print("batch cancelled: {}\n", .{cancelled});
        deinitPool();
        global_pool = try tp.ThreadPool.init(std.heap.page_allocator, .{
            .min_threads = 1,
            .max_threads = 1,
            .queue_capacity = if (cancelled) 128 else 2,
        });
        const pool = getPool();
        var gate: Gate = .{ .pool = pool, .cancelled = cancelled };
        _ = try pool.submit(Gate.hold, &gate, .{});
        while (!gate.entered.load(.acquire)) std.Thread.yield() catch {};
        const canceller = if (cancelled) try std.Thread.spawn(.{}, Gate.cancel, .{&gate}) else null;
        defer if (canceller) |t| t.join();
        try check(1000);
    }
    errdefer std.debug.print("pool shut down\n", .{});
    try check(1000);
}

fn checkZoneRecordParse(len: usize) !void {
    // Root name, type A, class IN, a TTL that names the record, no RDATA.
    var wire: [max_items][11]u8 = undefined;
    var inputs: [max_items][]const u8 = undefined;
    var results: [max_items]ParsedRecord = @splat(.{ .name = "", .rtype = 0, .rclass = 0, .ttl = max_items, .rdata = "", .valid = false });
    for (&inputs, &wire, 0..) |*input, *raw, i| {
        raw.* = .{ 0, 0, 1, 0, 1, 0, 0, @intCast(i >> 8), @truncate(i), 0, 0 };
        input.* = raw;
    }
    parallelZoneRecordParse(std.testing.allocator, inputs[0..len], results[0..len]);
    for (results[0..len], 0..) |result, i| {
        try std.testing.expect(result.valid);
        try std.testing.expectEqual(i, result.ttl);
    }
}

test "parallelZoneRecordParse parses every record once" {
    try checkEveryItem(checkZoneRecordParse);
}
