const std = @import("std");
const build_options = @import("build_options");
const windows = std.os.windows;
const registry = @import("registry");
const config = @import("config");
const nodeversion = @import("nodeversion");
const eventlog = @import("eventlog");
const shimintegrity = @import("shimintegrity");
const jobobject = @import("jobobject");
const shim_bun = @import("shim_bun");
const shim_link = @import("shim_link");

const shim_version = build_options.version;

// Marks shim names parked aside because the running image blocked deletion.
const stale_shim_marker = ".nvm-retired-";

extern "kernel32" fn CopyFileW(
    lpExistingFileName: [*:0]const u16,
    lpNewFileName: [*:0]const u16,
    bFailIfExists: windows.BOOL,
) callconv(.winapi) windows.BOOL;

pub fn main() !void {
    _ = eventlog;
    jobobject.bindKillOnCloseJob();

    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var force = false;
    var dry_run = false;
    var silent = false;
    var want_sign_changed = false;
    var target_version_dir: ?[]const u8 = null;
    const argv = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, argv);

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--nvm-shim-version")) {
            std.debug.print("{s}\n", .{shim_version});
            return;
        }

        if (std.mem.eql(u8, arg, "--force")) {
            force = true;
            continue;
        }

        if (std.mem.eql(u8, arg, "--dry-run")) {
            dry_run = true;
            continue;
        }

        if (std.mem.eql(u8, arg, "--silent")) {
            silent = true;
            continue;
        }

        if (std.mem.eql(u8, arg, "--sign-changed")) {
            want_sign_changed = true;
            continue;
        }

        if (target_version_dir == null) {
            target_version_dir = arg;
            continue;
        }

        if (!silent) {
            std.debug.print("Unknown argument: {s}\n", .{arg});
            std.debug.print("Usage: reshim [--force] [--dry-run] [--silent] [--sign-changed] [node_install_dir]\n", .{});
        }
        return;
    }

    const forward_sign_changed = want_sign_changed and parentIsNvmExe(allocator);

    const install_root = if (target_version_dir == null)
        try nodeversion.loadInstallRoot(allocator)
    else
        try allocator.dupe(u8, std.fs.path.dirname(target_version_dir.?) orelse ".");
    defer allocator.free(install_root);

    // Fixed per-user runtime root (not parent(InstallRoot)). Custom InstallRoot
    // on another drive must not relocate .shim / proxy.exe away from PATH .nodejs.
    const data_root = try nodeversion.loadDataRoot(allocator);
    defer allocator.free(data_root);

    const shim_dir = try std.fs.path.join(allocator, &.{ data_root, ".shim" });
    defer allocator.free(shim_dir);

    var existing_before_force = std.StringHashMap(void).init(allocator);
    defer {
        var it_existing_before_force = existing_before_force.keyIterator();
        while (it_existing_before_force.next()) |k| allocator.free(k.*);
        existing_before_force.deinit();
    }

    if (!dry_run) {
        sweepRetiredShims(allocator, shim_dir);
    }

    if (force) {
        try collectExistingShimNames(allocator, shim_dir, &existing_before_force);
    }

    var cmd_names = if (target_version_dir) |version_dir|
        try collectCmdNamesFromVersionDir(allocator, version_dir)
    else
        try collectCmdNamesFromInstallRoot(allocator, install_root);
    var planned_removals = std.ArrayListUnmanaged([]const u8){};
    defer {
        for (planned_removals.items) |name| allocator.free(name);
        planned_removals.deinit(allocator);
    }

    const proxy_path = try std.fs.path.join(allocator, &.{ data_root, "proxy.exe" });
    defer allocator.free(proxy_path);

    const program_node_shim = shimintegrity.resolveProgramNodeShimPath(allocator) catch null;
    defer if (program_node_shim) |path| allocator.free(path);

    cmd_names = try reconcileShimExecutables(allocator, shim_dir, proxy_path, program_node_shim, cmd_names, force, dry_run, &planned_removals);
    defer freeNameList(allocator, cmd_names);

    reportReservedNvmCommand(allocator, silent, dry_run, planned_removals.items);

    if (dry_run) {
        try writeDryRunJson(allocator, cmd_names, planned_removals.items);
        return;
    }

    // std.debug.print("InstallRoot={s}\n", .{install_root});
    // std.debug.print("ShimDir={s}\n", .{shim_dir});

    if (cmd_names.len == 0) {
        prewarmShims(allocator, shim_dir, silent);
        signVersionScriptsAfterReshim(allocator, install_root, target_version_dir, silent, forward_sign_changed);
        try writeStdoutf(allocator, silent, "All shims up to date.\n", .{});
        return;
    }

    std.fs.accessAbsolute(proxy_path, .{}) catch {
        const program_proxy_path = resolveSiblingProgramProxyPath(allocator) catch {
            prewarmShims(allocator, shim_dir, silent);
            std.debug.print("proxy.exe not found at {s}, cannot create shims.\n", .{proxy_path});
            return;
        };
        defer allocator.free(program_proxy_path);

        copyFile(allocator, program_proxy_path, proxy_path) catch {
            prewarmShims(allocator, shim_dir, silent);
            std.debug.print("proxy.exe not found at {s}, cannot create shims.\n", .{proxy_path});
            return;
        };
    };

    var linked: usize = 0;
    var failed: usize = 0;
    var saw_link_failed = false;
    for (cmd_names) |name| {
        const key = try allocator.dupe(u8, name);
        defer allocator.free(key);
        _ = std.ascii.lowerString(key, key);
        const existed_before_force = force and existing_before_force.contains(key);

        const link_name = try std.mem.concat(allocator, u8, &.{ name, ".exe" });
        defer allocator.free(link_name);
        const link_path = try std.fs.path.join(allocator, &.{ shim_dir, link_name });
        defer allocator.free(link_path);

        shim_link.createShimLink(allocator, link_path, proxy_path) catch |err| {
            failed += 1;
            if (err == error.ShimFileInUse) {
                std.debug.print("  failed {s}: in use by a running process (close it, then run 'nvm reshim --force')\n", .{link_name});
            } else {
                saw_link_failed = true;
                std.debug.print("  failed {s}: {}\n", .{ link_name, err });
            }
            if (existed_before_force) {
                const removed_msg = std.fmt.allocPrint(allocator, "Global module '{s}' was removed in shim mode.", .{name}) catch null;
                if (removed_msg) |msg| {
                    defer allocator.free(msg);
                    eventlog.writeInfo(allocator, "reshim", msg);
                }
            }
            continue;
        };
        try writeStdoutf(allocator, silent, "  linked: {s}\n", .{link_name});
        if (!existed_before_force and shouldLogModuleEvent(name)) {
            const created_msg = std.fmt.allocPrint(allocator, "Global module '{s}' was made available in shim mode.", .{name}) catch null;
            if (created_msg) |msg| {
                defer allocator.free(msg);
                eventlog.writeInfo(allocator, "reshim", msg);
            }
        }
        linked += 1;
    }

    try writeStdoutf(allocator, silent, "\nCreated {d} shim(s).\n", .{linked});
    if (failed > 0) {
        if (saw_link_failed) {
            shim_link.printShimLinkGuidance();
        }
        std.debug.print("reshim failed: {d} shim(s) could not be created.\n", .{failed});
        std.process.exit(1);
    }
    prewarmShims(allocator, shim_dir, silent);
    signVersionScriptsAfterReshim(allocator, install_root, target_version_dir, silent, forward_sign_changed);
}

fn signVersionScriptsAfterReshim(
    allocator: std.mem.Allocator,
    install_root: []const u8,
    target_version_dir: ?[]const u8,
    silent: bool,
    sign_changed: bool,
) void {
    if (target_version_dir) |version_dir| {
        signVersionScripts(allocator, install_root, version_dir, sign_changed);
        return;
    }
    if (silent) {
        signActiveVersionScripts(allocator, install_root, sign_changed);
        return;
    }
    signVersionScripts(allocator, install_root, null, sign_changed);
}

fn signActiveVersionScripts(allocator: std.mem.Allocator, install_root: []const u8, sign_changed: bool) void {
    const version_dir_opt = nodeversion.activeVersionInstallDir(allocator, install_root) catch return;
    const version_dir = version_dir_opt orelse return;
    defer allocator.free(version_dir);
    signVersionScripts(allocator, install_root, version_dir, sign_changed);
}

fn signVersionScripts(allocator: std.mem.Allocator, install_root: []const u8, target_version_dir: ?[]const u8, sign_changed: bool) void {
    const nvm_path = nodeversion.resolveNvmExePath(allocator) catch {
        std.debug.print("nvm.exe not found under ProgramRoot; cannot re-sign version scripts\n", .{});
        return;
    };
    defer allocator.free(nvm_path);

    if (target_version_dir) |version_dir| {
        spawnSignVersionScripts(allocator, nvm_path, version_dir, sign_changed);
        return;
    }

    var root_dir = std.fs.cwd().openDir(install_root, .{ .iterate = true }) catch return;
    defer root_dir.close();
    var it = root_dir.iterate();
    while (it.next() catch null) |entry| {
        if (entry.kind != .directory) continue;
        if (!(std.mem.startsWith(u8, entry.name, "v") or std.mem.startsWith(u8, entry.name, "V"))) continue;
        const version_dir = std.fs.path.join(allocator, &.{ install_root, entry.name }) catch continue;
        defer allocator.free(version_dir);
        spawnSignVersionScripts(allocator, nvm_path, version_dir, sign_changed);
    }
}

fn spawnSignVersionScripts(allocator: std.mem.Allocator, nvm_path: []const u8, version_dir: []const u8, sign_changed: bool) void {
    var argv_buf: [4][]const u8 = undefined;
    argv_buf[0] = nvm_path;
    argv_buf[1] = "--sign-version-scripts";
    argv_buf[2] = version_dir;
    const argv: []const []const u8 = if (sign_changed) blk: {
        argv_buf[3] = "--sign-changed";
        break :blk argv_buf[0..4];
    } else argv_buf[0..3];
    var child = std.process.Child.init(argv, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Inherit;
    child.spawn() catch {
        std.debug.print("failed to start nvm.exe to sign scripts in {s}\n", .{version_dir});
        return;
    };
    const term = child.wait() catch {
        std.debug.print("failed to sign scripts in {s}\n", .{version_dir});
        return;
    };
    switch (term) {
        .Exited => |code| {
            if (code != 0) {
                std.debug.print("failed to sign scripts in {s} (nvm exit {d})\n", .{ version_dir, code });
            }
        },
        else => std.debug.print("failed to sign scripts in {s}\n", .{version_dir}),
    }
}

fn parentIsNvmExe(allocator: std.mem.Allocator) bool {
    const ancestors = eventlog.listAncestorImagePaths(allocator) catch return false;
    defer eventlog.freeAncestorImagePaths(allocator, ancestors);
    if (ancestors.len == 0) return false;
    const self = std.fs.selfExePathAlloc(allocator) catch return false;
    defer allocator.free(self);
    const utils_dir = std.fs.path.dirname(self) orelse return false;
    const program_root = std.fs.path.dirname(utils_dir) orelse return false;
    const nvm_exe = std.fs.path.join(allocator, &.{ program_root, "nvm.exe" }) catch return false;
    defer allocator.free(nvm_exe);
    return std.ascii.eqlIgnoreCase(ancestors[0], nvm_exe);
}

fn prewarmShims(allocator: std.mem.Allocator, shim_dir: []const u8, silent: bool) void {
    // Wait (not fire-and-forget) so KillOnClose / unlink locks stay safe.
    // Always run on --silent (`nvm use` / install) so first launch of node and
    // common package-manager shims after a version switch is warm.
    // Timeout kills hung prewarm (same idea as installer #1390).
    // Missing shims (e.g. yarn not installed) are skipped.
    _ = silent;
    const names = [_][]const u8{ "node", "npm", "npx", "yarn", "pnpm" };
    for (names) |name| {
        runPrewarmCommand(allocator, shim_dir, name);
    }
}

fn runPrewarmCommand(allocator: std.mem.Allocator, shim_dir: []const u8, command_name: []const u8) void {
    const exe_name = std.fmt.allocPrint(allocator, "{s}.exe", .{command_name}) catch return;
    defer allocator.free(exe_name);

    const exe_path = std.fs.path.join(allocator, &.{ shim_dir, exe_name }) catch return;
    defer allocator.free(exe_path);

    std.fs.accessAbsolute(exe_path, .{}) catch return;

    var child = std.process.Child.init(&.{ exe_path, "-v" }, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;

    child.spawn() catch return;
    // On Windows, Child.id is hProcess. Cap wait so a hung node/npm cannot
    // block nvm use forever; kill + cleanup on timeout.
    windows.WaitForSingleObjectEx(child.id, 15_000, false) catch {
        // kill() reaps on success; AlreadyTerminated race still needs wait().
        _ = child.kill() catch {
            _ = child.wait() catch {};
            return;
        };
        return;
    };
    _ = child.wait() catch return;
}

fn resolveSiblingProgramProxyPath(allocator: std.mem.Allocator) ![]u8 {
    const self_path = try std.fs.selfExePathAlloc(allocator);
    defer allocator.free(self_path);

    const self_dir = std.fs.path.dirname(self_path) orelse return error.ProxyExecutableNotFound;
    const proxy_path = try std.fs.path.join(allocator, &.{ self_dir, "proxy.exe" });
    errdefer allocator.free(proxy_path);

    std.fs.accessAbsolute(proxy_path, .{}) catch return error.ProxyExecutableNotFound;

    return proxy_path;
}

fn copyFile(allocator: std.mem.Allocator, source_path: []const u8, target_path: []const u8) !void {
    const source_w = try std.unicode.utf8ToUtf16LeAllocZ(allocator, source_path);
    defer allocator.free(source_w);
    const target_w = try std.unicode.utf8ToUtf16LeAllocZ(allocator, target_path);
    defer allocator.free(target_w);

    if (CopyFileW(source_w, target_w, 0) == 0) {
        return error.CopyFileFailed;
    }
}

fn deleteFileWithRetries(abs_path: []const u8) !void {
    const max_attempts: usize = 50;
    var attempt: usize = 0;
    while (attempt < max_attempts) : (attempt += 1) {
        std.fs.deleteFileAbsolute(abs_path) catch |err| {
            if (err == error.AccessDenied and attempt + 1 < max_attempts) {
                std.Thread.sleep(5 * std.time.ns_per_ms);
                continue;
            }
            return err;
        };
        return;
    }
}

// Windows refuses to delete the last remaining hardlink to an image mapped by a
// running process, so a stale shim left over from a proxy upgrade can never be
// replaced while anything launched through it is alive. Renaming is still
// allowed, so park the name aside and sweep it on a later run.
fn retireStaleShim(allocator: std.mem.Allocator, shim_dir: []const u8, file_name: []const u8) !void {
    const stamp: u64 = @intCast(std.time.nanoTimestamp() & 0xFFFFFFFFFFFF);
    const retired_name = try std.fmt.allocPrint(allocator, "{s}{s}{x}", .{
        file_name,
        stale_shim_marker,
        stamp,
    });
    defer allocator.free(retired_name);

    const from_path = try std.fs.path.join(allocator, &.{ shim_dir, file_name });
    defer allocator.free(from_path);
    const to_path = try std.fs.path.join(allocator, &.{ shim_dir, retired_name });
    defer allocator.free(to_path);

    try std.fs.renameAbsolute(from_path, to_path);
}

fn sweepRetiredShims(allocator: std.mem.Allocator, shim_dir: []const u8) void {
    var shim = std.fs.openDirAbsolute(shim_dir, .{ .iterate = true }) catch return;
    defer shim.close();

    var retired = std.ArrayListUnmanaged([]const u8){};
    defer {
        for (retired.items) |name| allocator.free(name);
        retired.deinit(allocator);
    }

    var iter = shim.iterate();
    while (iter.next() catch null) |entry| {
        if (entry.kind != .file) continue;
        if (std.mem.indexOf(u8, entry.name, stale_shim_marker) == null) continue;
        retired.append(allocator, allocator.dupe(u8, entry.name) catch continue) catch continue;
    }

    for (retired.items) |name| {
        shim.deleteFile(name) catch continue;
    }
}

fn writeDryRunJson(allocator: std.mem.Allocator, create_names: []const []const u8, remove_names: []const []const u8) !void {
    var json = std.ArrayListUnmanaged(u8){};
    defer json.deinit(allocator);

    try json.appendSlice(allocator, "{\"create\":[");
    for (create_names, 0..) |name, i| {
        if (i != 0) try json.append(allocator, ',');
        try json.append(allocator, '"');
        try appendJsonEscaped(allocator, &json, name);
        try json.appendSlice(allocator, ".exe\"");
    }

    try json.appendSlice(allocator, "],\"remove\":[");
    for (remove_names, 0..) |name, i| {
        if (i != 0) try json.append(allocator, ',');
        try json.append(allocator, '"');
        try appendJsonEscaped(allocator, &json, name);
        try json.append(allocator, '"');
    }
    try json.appendSlice(allocator, "]}");

    try std.fs.File.stdout().writeAll(json.items);
    try std.fs.File.stdout().writeAll("\n");
}

fn writeStdoutf(allocator: std.mem.Allocator, silent: bool, comptime fmt: []const u8, args: anytype) !void {
    if (silent) return;
    const msg = try std.fmt.allocPrint(allocator, fmt, args);
    defer allocator.free(msg);
    try std.fs.File.stdout().writeAll(msg);
}

fn appendJsonEscaped(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), input: []const u8) !void {
    for (input) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => {
                if (ch < 0x20) {
                    const escaped = try std.fmt.allocPrint(allocator, "\\u{X:0>4}", .{@as(u16, ch)});
                    defer allocator.free(escaped);
                    try out.appendSlice(allocator, escaped);
                } else {
                    try out.append(allocator, ch);
                }
            },
        }
    }
}

fn reconcileShimExecutables(
    allocator: std.mem.Allocator,
    shim_dir: []const u8,
    proxy_path: []const u8,
    program_node_shim: ?[]const u8,
    cmd_names: []const []const u8,
    force: bool,
    dry_run: bool,
    planned_removals: *std.ArrayListUnmanaged([]const u8),
) ![]const []const u8 {
    const RemovalCandidate = struct {
        file_name: []const u8,
        log_module_removed: bool,
    };

    var live = std.StringHashMap(void).init(allocator);
    defer {
        var it = live.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        live.deinit();
    }

    var existing = std.StringHashMap(void).init(allocator);
    defer {
        var it = existing.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        existing.deinit();
    }

    var out = std.ArrayListUnmanaged([]const u8){};
    defer out.deinit(allocator);

    var removals = std.ArrayListUnmanaged(RemovalCandidate){};
    defer {
        for (removals.items) |candidate| allocator.free(candidate.file_name);
        removals.deinit(allocator);
    }

    const node_shim_path = try std.fs.path.join(allocator, &.{ shim_dir, "node.exe" });
    defer allocator.free(node_shim_path);
    if (program_node_shim) |canonical_node| {
        if (std.fs.accessAbsolute(node_shim_path, .{})) {
            if (!shimintegrity.filesHaveSameContents(node_shim_path, canonical_node)) {
                try removals.append(allocator, .{
                    .file_name = try allocator.dupe(u8, "node.exe"),
                    .log_module_removed = false,
                });
            }
        } else |_| {}
    }

    for (cmd_names) |name| {
        const key = try allocator.dupe(u8, name);
        _ = std.ascii.lowerString(key, key);

        if (live.contains(key)) {
            allocator.free(key);
            continue;
        }

        try live.put(key, {});
    }

    var shim = std.fs.openDirAbsolute(shim_dir, .{ .iterate = true }) catch {
        for (cmd_names) |name| {
            try out.append(allocator, try allocator.dupe(u8, name));
        }

        freeNameList(allocator, cmd_names);
        return out.toOwnedSlice(allocator);
    };
    defer shim.close();

    var iter = shim.iterate();
    while (try iter.next()) |entry| {
        if (entry.kind != .file) continue;
        if (std.mem.indexOf(u8, entry.name, stale_shim_marker) != null) continue;
        if (!std.ascii.endsWithIgnoreCase(entry.name, ".exe")) continue;
        if (std.ascii.eqlIgnoreCase(entry.name, "node.exe")) continue;
        if (entry.name.len <= 4) continue;

        // Never keep a proxy named nvm.exe: it collides with the real CLI (#1602).
        if (std.ascii.eqlIgnoreCase(entry.name, "nvm.exe")) {
            try removals.append(allocator, .{
                .file_name = try allocator.dupe(u8, entry.name),
                .log_module_removed = false,
            });
            continue;
        }

        const base_name = entry.name[0 .. entry.name.len - 4];
        const key = try allocator.dupe(u8, base_name);
        defer allocator.free(key);
        _ = std.ascii.lowerString(key, key);

        if (live.contains(key)) {
            const shim_path = try std.fs.path.join(allocator, &.{ shim_dir, entry.name });
            defer allocator.free(shim_path);

            if (force or !shimintegrity.filesHaveSameContents(shim_path, proxy_path)) {
            if (force) {
                if (!shimintegrity.filesHaveSameContents(shim_path, proxy_path)) {
                    try removals.append(allocator, .{
                        .file_name = try allocator.dupe(u8, entry.name),
                        .log_module_removed = false,
                    });
                } else {
                    try existing.put(try allocator.dupe(u8, key), {});
                }
                continue;
            }

                try removals.append(allocator, .{
                    .file_name = try allocator.dupe(u8, entry.name),
                    .log_module_removed = shouldLogModuleEvent(base_name),
                });
                continue;
            }

            try existing.put(try allocator.dupe(u8, key), {});
            continue;
        }

        if (!live.contains(key)) {
            try removals.append(allocator, .{
                .file_name = try allocator.dupe(u8, entry.name),
                .log_module_removed = shouldLogModuleEvent(base_name),
            });
        }
    }

    for (removals.items) |candidate| {
        try planned_removals.append(allocator, try allocator.dupe(u8, candidate.file_name));

        if (dry_run) continue;

        const remove_path = try std.fs.path.join(allocator, &.{ shim_dir, candidate.file_name });
        defer allocator.free(remove_path);

        deleteFileWithRetries(remove_path) catch {
            retireStaleShim(allocator, shim_dir, candidate.file_name) catch |err| {
                if (err == error.AccessDenied) {
                    std.debug.print("  skipped {s}: access denied (close using processes, then run 'nvm reshim --force')\n", .{candidate.file_name});
                } else {
                    std.debug.print("  failed to replace {s}: {}\n", .{ candidate.file_name, err });
                }
                continue;
            };
        };

        if (candidate.log_module_removed and candidate.file_name.len > 4) {
            const base_name = candidate.file_name[0 .. candidate.file_name.len - 4];
            const removed_msg = std.fmt.allocPrint(allocator, "Global module '{s}' was removed in shim mode.", .{base_name}) catch null;
            if (removed_msg) |msg| {
                defer allocator.free(msg);
                eventlog.writeInfo(allocator, "reshim", msg);
            }
        }
    }

    for (cmd_names) |name| {
        const key = try allocator.dupe(u8, name);
        defer allocator.free(key);
        _ = std.ascii.lowerString(key, key);
        const is_existing = existing.contains(key);

        if (!is_existing) {
            try out.append(allocator, try allocator.dupe(u8, name));
        }
    }

    freeNameList(allocator, cmd_names);
    return out.toOwnedSlice(allocator);
}

fn freeNameList(allocator: std.mem.Allocator, names: []const []const u8) void {
    for (names) |name| allocator.free(name);
    allocator.free(names);
}

fn collectCmdNamesFromInstallRoot(allocator: std.mem.Allocator, install_root: []const u8) ![]const []const u8 {
    skipped_reserved_nvm_command = false;
    var dedupe = std.StringHashMap(void).init(allocator);
    defer {
        var it = dedupe.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        dedupe.deinit();
    }

    var names = std.ArrayListUnmanaged([]const u8){};
    defer names.deinit(allocator);

    var root_dir = try std.fs.openDirAbsolute(install_root, .{ .iterate = true });
    defer root_dir.close();

    var root_iter = root_dir.iterate();
    while (try root_iter.next()) |entry| {
        if (entry.kind != .directory) continue;
        if (!isVersionDirName(entry.name)) continue;

        var version_dir = root_dir.openDir(entry.name, .{ .iterate = true }) catch continue;
        defer version_dir.close();

        try collectCmdNamesFromCommandDirectory(allocator, &version_dir, &dedupe, &names);
    }

    try appendPnpmHomeBinCmdNames(allocator, &dedupe, &names);
    try appendYarnClassicBinCmdNames(allocator, &dedupe, &names);
    try appendDefaultPackageManagerShims(allocator, &dedupe, &names);

    std.mem.sort([]const u8, names.items, {}, lessThanIgnoreCase);
    return names.toOwnedSlice(allocator);
}

fn collectCmdNamesFromVersionDir(allocator: std.mem.Allocator, version_dir_path: []const u8) ![]const []const u8 {
    skipped_reserved_nvm_command = false;
    var dedupe = std.StringHashMap(void).init(allocator);
    defer {
        var it = dedupe.keyIterator();
        while (it.next()) |k| allocator.free(k.*);
        dedupe.deinit();
    }

    var names = std.ArrayListUnmanaged([]const u8){};
    defer names.deinit(allocator);

    const is_abs = std.fs.path.isAbsolute(version_dir_path);
    var version_dir = if (is_abs)
        try std.fs.openDirAbsolute(version_dir_path, .{ .iterate = true })
    else
        try std.fs.cwd().openDir(version_dir_path, .{ .iterate = true });
    defer version_dir.close();

    try collectCmdNamesFromCommandDirectory(allocator, &version_dir, &dedupe, &names);
    try appendPnpmHomeBinCmdNames(allocator, &dedupe, &names);
    try appendYarnClassicBinCmdNames(allocator, &dedupe, &names);
    try appendDefaultPackageManagerShims(allocator, &dedupe, &names);

    std.mem.sort([]const u8, names.items, {}, lessThanIgnoreCase);
    return names.toOwnedSlice(allocator);
}

fn appendDefaultPackageManagerShims(
    allocator: std.mem.Allocator,
    dedupe: *std.StringHashMap(void),
    names: *std.ArrayListUnmanaged([]const u8),
) !void {
    // Always-on PATH names. Proxy falls back to corepack.js when no *.cmd exists.
    try appendUniqueCommandName(allocator, dedupe, names, "pnpm");
    try appendUniqueCommandName(allocator, dedupe, names, "yarn");
    try appendUniqueCommandName(allocator, dedupe, names, "yarnpkg");
    if (shim_bun.enabled(allocator, build_options.certified)) {
        try appendUniqueCommandName(allocator, dedupe, names, "bun");
        try appendUniqueCommandName(allocator, dedupe, names, "bunx");
    }
}

fn collectCmdNamesFromCommandDirectory(
    allocator: std.mem.Allocator,
    dir: *std.fs.Dir,
    dedupe: *std.StringHashMap(void),
    names: *std.ArrayListUnmanaged([]const u8),
) !void {
    var iter = dir.iterate();
    while (try iter.next()) |file_entry| {
        if (file_entry.kind != .file) continue;
        if (!std.ascii.endsWithIgnoreCase(file_entry.name, ".cmd")) continue;
        if (file_entry.name.len <= 4) continue;

        const base_name = file_entry.name[0 .. file_entry.name.len - 4];
        try appendUniqueCommandName(allocator, dedupe, names, base_name);
    }
}

fn appendPnpmHomeBinCmdNames(
    allocator: std.mem.Allocator,
    dedupe: *std.StringHashMap(void),
    names: *std.ArrayListUnmanaged([]const u8),
) !void {
    const pnpm_home = (try getOptionalEnvVarOwned(allocator, "PNPM_HOME")) orelse return;
    defer allocator.free(pnpm_home);

    const pnpm_home_bin = try std.fs.path.join(allocator, &.{ pnpm_home, "bin" });
    defer allocator.free(pnpm_home_bin);

    const is_abs = std.fs.path.isAbsolute(pnpm_home_bin);
    var pnpm_bin_dir = if (is_abs)
        std.fs.openDirAbsolute(pnpm_home_bin, .{ .iterate = true }) catch return
    else
        std.fs.cwd().openDir(pnpm_home_bin, .{ .iterate = true }) catch return;
    defer pnpm_bin_dir.close();

    try collectCmdNamesFromCommandDirectory(allocator, &pnpm_bin_dir, dedupe, names);
}

fn yarnClassicGlobalBinDir(allocator: std.mem.Allocator) !?[]u8 {
    const local = (try getOptionalEnvVarOwned(allocator, "LOCALAPPDATA")) orelse return null;
    defer allocator.free(local);
    return try std.fs.path.join(allocator, &.{ local, "Yarn", "bin" });
}

fn appendYarnClassicBinCmdNames(
    allocator: std.mem.Allocator,
    dedupe: *std.StringHashMap(void),
    names: *std.ArrayListUnmanaged([]const u8),
) !void {
    const yarn_bin = (try yarnClassicGlobalBinDir(allocator)) orelse return;
    defer allocator.free(yarn_bin);

    const is_abs = std.fs.path.isAbsolute(yarn_bin);
    var yarn_bin_dir = if (is_abs)
        std.fs.openDirAbsolute(yarn_bin, .{ .iterate = true }) catch return
    else
        std.fs.cwd().openDir(yarn_bin, .{ .iterate = true }) catch return;
    defer yarn_bin_dir.close();

    try collectCmdNamesFromCommandDirectory(allocator, &yarn_bin_dir, dedupe, names);
}

var skipped_reserved_nvm_command = false;

const reserved_nvm_command_warning =
    "Skipped global command 'nvm': that name is reserved for NVM for Windows. The module can stay installed, but nvm will continue to run nvm.exe.";

fn isReservedShimCommandName(name: []const u8) bool {
    // A proxy named nvm.exe in .shim makes auto-detect re-enter the shim (#1602).
    return std.ascii.eqlIgnoreCase(name, "nvm");
}

fn plannedRemovalsIncludeNvm(planned_removals: []const []const u8) bool {
    for (planned_removals) |name| {
        if (std.ascii.eqlIgnoreCase(name, "nvm.exe")) return true;
    }
    return false;
}

fn reportReservedNvmCommand(
    allocator: std.mem.Allocator,
    silent: bool,
    dry_run: bool,
    planned_removals: []const []const u8,
) void {
    if (!skipped_reserved_nvm_command and !plannedRemovalsIncludeNvm(planned_removals)) return;

    // Silent post-install reshim discards stdout/stderr, so the event log is the record.
    if (!dry_run) {
        eventlog.writeWarning(allocator, "reshim", reserved_nvm_command_warning);
    }
    if (!silent) {
        std.debug.print("{s}\n", .{reserved_nvm_command_warning});
    }
}

fn appendUniqueCommandName(
    allocator: std.mem.Allocator,
    dedupe: *std.StringHashMap(void),
    names: *std.ArrayListUnmanaged([]const u8),
    base_name: []const u8,
) !void {
    if (isReservedShimCommandName(base_name)) {
        skipped_reserved_nvm_command = true;
        return;
    }

    const key = try allocator.dupe(u8, base_name);
    _ = std.ascii.lowerString(key, key);

    if (dedupe.contains(key)) {
        allocator.free(key);
        return;
    }

    try dedupe.put(key, {});
    try names.append(allocator, try allocator.dupe(u8, base_name));
}

fn getOptionalEnvVarOwned(allocator: std.mem.Allocator, name: []const u8) !?[]u8 {
    const raw = std.process.getEnvVarOwned(allocator, name) catch |err| switch (err) {
        error.EnvironmentVariableNotFound => return null,
        else => return err,
    };

    const trimmed = std.mem.trim(u8, raw, " \t\r\n\"");
    if (trimmed.len == 0) {
        allocator.free(raw);
        return null;
    }

    if (trimmed.ptr == raw.ptr and trimmed.len == raw.len) {
        return raw;
    }

    const copy = try allocator.dupe(u8, trimmed);
    allocator.free(raw);
    return copy;
}

fn lessThanIgnoreCase(_: void, a: []const u8, b: []const u8) bool {
    return std.ascii.lessThanIgnoreCase(a, b);
}

fn collectExistingShimNames(allocator: std.mem.Allocator, shim_dir: []const u8, out: *std.StringHashMap(void)) !void {
    var shim = std.fs.openDirAbsolute(shim_dir, .{ .iterate = true }) catch return;
    defer shim.close();

    var iter = shim.iterate();
    while (try iter.next()) |entry| {
        if (entry.kind != .file) continue;
        if (std.mem.indexOf(u8, entry.name, stale_shim_marker) != null) continue;
        if (!std.ascii.endsWithIgnoreCase(entry.name, ".exe")) continue;
        if (std.ascii.eqlIgnoreCase(entry.name, "node.exe")) continue;
        if (entry.name.len <= 4) continue;

        const base_name = entry.name[0 .. entry.name.len - 4];
        const key = try allocator.dupe(u8, base_name);
        _ = std.ascii.lowerString(key, key);

        if (out.contains(key)) {
            allocator.free(key);
            continue;
        }

        try out.put(key, {});
    }
}

fn shouldLogModuleEvent(name: []const u8) bool {
    return !std.ascii.eqlIgnoreCase(name, "npm") and
        !std.ascii.eqlIgnoreCase(name, "npx") and
        !std.ascii.eqlIgnoreCase(name, "pnpm");
}

fn isVersionDirName(name: []const u8) bool {
    if (name.len < 2) return false;
    if (name[0] != 'v' and name[0] != 'V') return false;

    var i: usize = 1;
    var segment_count: usize = 0;

    while (i < name.len) {
        const segment_start = i;
        while (i < name.len and std.ascii.isDigit(name[i])) : (i += 1) {}
        if (i == segment_start) return false;

        segment_count += 1;
        if (i == name.len) break;
        if (name[i] != '.') return false;
        i += 1;
    }

    return segment_count == 3;
}

test "collectCmdNamesFromVersionDir includes Yarn Classic global cmds" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.makePath("node");
    try tmp.dir.makePath("Yarn\\bin");
    try tmp.dir.writeFile(.{ .sub_path = "Yarn\\bin\\vue.cmd", .data = "@ECHO off\r\n" });

    const version_dir = try tmp.dir.realpathAlloc(allocator, "node");
    defer allocator.free(version_dir);
    const fake_local = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(fake_local);

    const Env = struct {
        extern "kernel32" fn SetEnvironmentVariableW(
            lpName: [*:0]const u16,
            lpValue: ?[*:0]const u16,
        ) callconv(.winapi) std.os.windows.BOOL;

        fn setLocalAppData(gpa: std.mem.Allocator, value: []const u8) !void {
            const name_w = try std.unicode.utf8ToUtf16LeAllocZ(gpa, "LOCALAPPDATA");
            defer gpa.free(name_w);
            const value_w = try std.unicode.utf8ToUtf16LeAllocZ(gpa, value);
            defer gpa.free(value_w);
            if (SetEnvironmentVariableW(name_w, value_w) == 0) return error.SetEnvironmentVariableFailed;
        }
    };

    const previous = std.process.getEnvVarOwned(allocator, "LOCALAPPDATA") catch null;
    defer if (previous) |value| allocator.free(value);
    try Env.setLocalAppData(allocator, fake_local);
    defer {
        if (previous) |value| {
            Env.setLocalAppData(allocator, value) catch {};
        }
    }

    const names = try collectCmdNamesFromVersionDir(allocator, version_dir);
    defer freeNameList(allocator, names);

    var found_vue = false;
    for (names) |name| {
        if (std.ascii.eqlIgnoreCase(name, "vue")) found_vue = true;
    }
    try std.testing.expect(found_vue);
}

test "reserved nvm command is never collected as a global shim" {
    try std.testing.expect(isReservedShimCommandName("nvm"));
    try std.testing.expect(isReservedShimCommandName("NVM"));
    try std.testing.expect(!isReservedShimCommandName("npm"));
}

test "collectCmdNamesFromVersionDir skips nvm.cmd" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(.{ .sub_path = "nvm.cmd", .data = "@ECHO off\r\n" });
    try tmp.dir.writeFile(.{ .sub_path = "vue.cmd", .data = "@ECHO off\r\n" });

    const version_dir = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(version_dir);

    const names = try collectCmdNamesFromVersionDir(allocator, version_dir);
    defer freeNameList(allocator, names);

    var found_nvm = false;
    var found_vue = false;
    for (names) |name| {
        if (std.ascii.eqlIgnoreCase(name, "nvm")) found_nvm = true;
        if (std.ascii.eqlIgnoreCase(name, "vue")) found_vue = true;
    }
    try std.testing.expect(!found_nvm);
    try std.testing.expect(found_vue);
    try std.testing.expect(skipped_reserved_nvm_command);
}

test "reserved nvm warning covers a skipped command and a leftover shim" {
    try std.testing.expect(std.mem.indexOf(u8, reserved_nvm_command_warning, "reserved for NVM for Windows") != null);
    try std.testing.expect(plannedRemovalsIncludeNvm(&[_][]const u8{"nvm.exe"}));
    try std.testing.expect(!plannedRemovalsIncludeNvm(&[_][]const u8{"npm.exe"}));
}
