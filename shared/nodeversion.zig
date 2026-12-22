const std = @import("std");
const windows = std.os.windows;
const registry = @import("registry");
const config = @import("config");
const resolver = @import("resolver");
const cmd_spawn = @import("cmd_spawn");
const errors = @import("errors");

const reg_path = config.preference_registry_root;
const policy_path = config.policy_registry_root;
const reg_value_version = config.reg_value_version;
const reg_value_root = config.reg_value_root;
const reg_value_auto_use = config.reg_value_auto_use;
const reg_value_auto_install = config.reg_value_auto_install;
const reg_value_auto_install_prompt = config.reg_value_auto_install_prompt;
const reg_value_auto_detect = config.reg_value_auto_detect;
const reg_value_aliases = config.reg_value_aliases;
const reg_value_log_executions = config.reg_value_log_executions;
const reg_value_access_token = config.reg_value_access_token;
const reg_value_last_license_verified_at = config.reg_value_last_license_verified_at;
const reg_value_air_gapped = config.reg_value_air_gapped;
const reg_value_enforce_permission_model = config.reg_value_enforce_permission_model;
const reg_value_permission_grant_audit = config.reg_value_permission_grant_audit;
const reg_value_freeze_v8_global_objects = config.reg_value_freeze_v8_global_objects;
const reg_value_disable_eval_and_string_execution = config.reg_value_disable_eval_and_string_execution;
const reg_value_package_manager_mismatch_action = config.reg_value_package_manager_mismatch_action;
const reg_value_npm_module_minimum_age = config.reg_value_npm_module_minimum_age;
const reg_value_block_package_manager_lifecycle_scripts = config.reg_value_block_package_manager_lifecycle_scripts;
const reg_value_npm_mirror = config.reg_value_npm_mirror;
const reg_nvm_cmd_path = config.reg_nvm_cmd_path;
const default_root = config.default_install_root;
const default_auto_detect = config.default_auto_detect;

const policy_hives = [_]windows.HKEY{
    windows.HKEY_LOCAL_MACHINE,
};

pub const PackageManagerMismatchAction = enum {
    ignore,
    warn,
    @"error",
};

pub const ShimConfig = struct {
    root: []u8,
    active_version: []u8,
    auto_use: bool,
    auto_install: bool,
    auto_install_prompt: bool,
    auto_detect: []const []const u8,
    aliases: []const []const u8,
    log_executions: bool,
    structured_logging: bool,
    enforce_permission_model: bool,
    /// True when the winning `EnforcePermissionModel` value is HKLM Policies.
    enforce_permission_model_machine_policy: bool,
    permission_grant_audit: bool,
    freeze_v8_global_objects: bool,
    disable_eval_and_string_execution: bool,
    package_manager_mismatch_action: PackageManagerMismatchAction,
    npm_module_minimum_age: ?u64,
    npm_module_minimum_age_machine_policy: bool,
    npm_registry_fallback: ?[]u8,
    block_package_manager_lifecycle_scripts: bool,
};

/// Certified Builds apply this when `NpmModuleMinimumAge` is unset. Community stays off.
pub const certified_npm_module_minimum_age_minutes: u64 = 2880;

pub fn effectiveNpmModuleMinimumAge(registered: ?u64, certified: bool) ?u64 {
    if (registered) |age| return age;
    if (certified) return certified_npm_module_minimum_age_minutes;
    return null;
}

pub const PackageManagerConstraint = struct {
    name: []u8,
    version_spec: []u8,

    pub fn deinit(self: PackageManagerConstraint, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.version_spec);
    }
};

pub const DetectedVersion = struct {
    version: []u8,
    source: []const u8,
};

var last_resolution_spec: []const u8 = "";

pub fn lastResolutionSpec() []const u8 {
    return last_resolution_spec;
}

pub fn hasInstalledVersions(root: []const u8) bool {
    var install_dir = std.fs.openDirAbsolute(root, .{ .iterate = true }) catch return false;
    defer install_dir.close();

    var it = install_dir.iterate();
    while (it.next() catch return false) |entry| {
        if (entry.kind != .directory) continue;
        if (entry.name.len < 2 or entry.name[0] != 'v') continue;

        var version_dir = install_dir.openDir(entry.name, .{}) catch continue;
        defer version_dir.close();
        version_dir.access("node.exe", .{}) catch continue;
        return true;
    }

    return false;
}

pub const ResolvedNode = struct {
    requested_version: []const u8,
    effective_version: []const u8,
    version_source: []const u8,
    detected_version: ?[]u8 = null,
    resolved_version: ?[]u8 = null,
    node_bin: ?[]u8 = null,

    pub fn deinit(self: ResolvedNode, allocator: std.mem.Allocator) void {
        if (self.node_bin) |value| allocator.free(value);
        if (self.resolved_version) |value| allocator.free(value);
        if (self.detected_version) |value| allocator.free(value);
    }
};

pub fn loadConfig(allocator: std.mem.Allocator) !ShimConfig {
    const config_hives = registry.preferenceHives();

    const raw_version = registry.queryStringWithFallback(allocator, config_hives, reg_path, reg_value_version) catch |err| switch (err) {
        error.RegistryValueNotFound => try allocator.dupe(u8, ""),
        else => return err,
    };
    const version = try resolver.normalizeVersionSpec(allocator, raw_version);
    allocator.free(raw_version);

    const root = try loadInstallRoot(allocator);

    const auto_use = (try queryDwordPolicyThenPref(allocator, config_hives, reg_value_auto_use)) orelse 1;
    // Match Go settings default (auto_install=false). Absent registry → off (DI-03).
    const auto_install = (try queryDwordPolicyThenPref(allocator, config_hives, reg_value_auto_install)) orelse 0;
    const auto_install_prompt = (try queryDwordPolicyThenPref(allocator, config_hives, reg_value_auto_install_prompt)) orelse 1;

    const auto_detect = auto_detect: {
        if (try queryMultiPolicyThenPref(allocator, config_hives, reg_value_auto_detect)) |configured| {
            if (configured.len > 0) break :auto_detect configured;
            freeStringList(allocator, configured);
        }

        if (try queryStringPolicyThenPref(allocator, config_hives, reg_value_auto_detect)) |auto_detect_raw| {
            defer allocator.free(auto_detect_raw);
            break :auto_detect try parseCsvList(allocator, auto_detect_raw);
        }

        break :auto_detect try parseCsvList(allocator, default_auto_detect);
    };
    const aliases = (try queryMultiPolicyThenPref(allocator, config_hives, reg_value_aliases)) orelse
        try allocator.alloc([]const u8, 0);
    const log_executions = (try queryDwordPolicyThenPref(allocator, config_hives, reg_value_log_executions)) orelse 0;
    const structured_logging = allowsStructuredLogging(allocator, config_hives);
    const enforce_permission = try loadPolicyOrPrefBoolSource(allocator, config_hives, reg_value_enforce_permission_model);
    const permission_grant_audit = try loadPolicyOrPrefBool(allocator, config_hives, reg_value_permission_grant_audit);
    const freeze_v8_global_objects = try loadPolicyOrPrefBool(allocator, config_hives, reg_value_freeze_v8_global_objects);
    const disable_eval_and_string_execution = try loadPolicyOrPrefBool(allocator, config_hives, reg_value_disable_eval_and_string_execution);
    const npm_registry_fallback = try loadFirstConfiguredRegistryValue(allocator, config_hives, reg_value_npm_mirror);
    const npm_module_minimum_age = try loadMinimumAgeMinutes(allocator, config_hives);

    const raw_package_manager_mismatch_action = (try queryStringPolicyThenPref(allocator, config_hives, reg_value_package_manager_mismatch_action)) orelse
        try allocator.dupe(u8, "error");
    defer allocator.free(raw_package_manager_mismatch_action);
    const package_manager_mismatch_action = parsePackageManagerMismatchAction(raw_package_manager_mismatch_action);
    const block_package_manager_lifecycle_scripts = try loadBlockPackageManagerLifecycleScripts(allocator);

    return .{
        .root = root,
        .active_version = version,
        .auto_use = auto_use != 0,
        .auto_install = auto_install != 0,
        .auto_install_prompt = auto_install_prompt != 0,
        .auto_detect = auto_detect,
        .aliases = aliases,
        .log_executions = log_executions != 0,
        .structured_logging = structured_logging,
        .enforce_permission_model = enforce_permission.value,
        .enforce_permission_model_machine_policy = enforce_permission.machine_policy,
        .permission_grant_audit = permission_grant_audit,
        .freeze_v8_global_objects = freeze_v8_global_objects,
        .disable_eval_and_string_execution = disable_eval_and_string_execution,
        .package_manager_mismatch_action = package_manager_mismatch_action,
        .npm_module_minimum_age = npm_module_minimum_age.minutes,
        .npm_module_minimum_age_machine_policy = npm_module_minimum_age.machine_policy,
        .npm_registry_fallback = npm_registry_fallback,
        .block_package_manager_lifecycle_scripts = block_package_manager_lifecycle_scripts,
    };
}

fn loadBlockPackageManagerLifecycleScripts(allocator: std.mem.Allocator) !bool {
    // HKLM policy only (Governance). HKCU preferences must not enable or disable this.
    if (!allowsMachinePolicy(allocator)) return false;
    if (try registry.queryDwordOptionalWithFallback(&policy_hives, policy_path, reg_value_block_package_manager_lifecycle_scripts)) |value| {
        return value != 0;
    }
    return false;
}

/// AllowsMachinePolicy matches Go license.AllowsMachinePolicy: honor Software\Policies
/// only with a non-expired governance entitlement (and commercial trust stamp).
pub fn allowsMachinePolicy(allocator: std.mem.Allocator) bool {
    const now = std.time.timestamp();
    const pref_hives = registry.preferenceHives();
    if (!commercialLicenseTrustOK(allocator, pref_hives, now)) return false;
    const token = readAccessTokenPolicyOrPref(allocator, pref_hives) orelse return false;
    defer allocator.free(token);
    return tokenAllowsGovernance(allocator, token, now);
}

fn readAccessTokenPolicyOrPref(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY) ?[]u8 {
    // Licensing secrets may live only under Policies even when other policy values are ignored.
    if (registry.queryBinaryOptional(allocator, windows.HKEY_LOCAL_MACHINE, policy_path, reg_value_access_token) catch null) |token| {
        return token;
    }
    for (pref_hives) |hive| {
        const token_optional = registry.queryBinaryOptional(allocator, hive, reg_path, reg_value_access_token) catch continue;
        if (token_optional) |token| return token;
    }
    return null;
}

fn tokenAllowsGovernance(allocator: std.mem.Allocator, raw_token: []const u8, now: i64) bool {
    var segments = std.mem.splitScalar(u8, std.mem.trim(u8, raw_token, " \t\r\n\x00"), '.');
    _ = segments.next() orelse return false;
    const encoded_payload = segments.next() orelse return false;
    _ = segments.next() orelse return false;
    if (segments.next() != null) return false;

    const payload_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded_payload) catch return false;
    const payload = allocator.alloc(u8, payload_len) catch return false;
    defer allocator.free(payload);
    std.base64.url_safe_no_pad.Decoder.decode(payload, encoded_payload) catch return false;

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, payload, .{}) catch return false;
    defer parsed.deinit();
    const claims = switch (parsed.value) {
        .object => |object| object,
        else => return false,
    };

    if (claims.get("tmp")) |temporary| {
        if (temporary != .bool or temporary.bool) return false;
    }
    if (!claimsAllowGovernance(claims)) return false;

    if (claims.get("nbf")) |not_before| {
        const timestamp = jsonInteger(not_before) orelse return false;
        if (timestamp > now) return false;
    }
    const expires = jsonInteger(claims.get("exp") orelse return false) orelse return false;
    const grace_seconds: i64 = 7 * 24 * 60 * 60;
    return now <= expires +| grace_seconds;
}

fn claimsAllowGovernance(claims: std.json.ObjectMap) bool {
    if (claims.get("lic")) |license_value| {
        if (licenseValueAllowsGovernance(license_value)) return true;
        if (licenseValueHasEntries(license_value)) return false;
    }
    const plan_value = claims.get("plan") orelse return false;
    return licenseValueAllowsGovernance(plan_value);
}

fn licenseValueAllowsGovernance(value: std.json.Value) bool {
    return switch (value) {
        .string => |s| entitlementAllowsGovernance(s),
        .array => |items| blk: {
            for (items.items) |item| {
                if (item != .string) continue;
                if (entitlementAllowsGovernance(item.string)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn entitlementAllowsGovernance(raw: []const u8) bool {
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, raw, " \t\r\n"), "governance");
}

fn allowsStructuredLogging(allocator: std.mem.Allocator, hives: []const windows.HKEY) bool {
    const now = std.time.timestamp();
    if (!commercialLicenseTrustOK(allocator, hives, now)) return false;
    for (hives) |hive| {
        const token_optional = registry.queryBinaryOptional(allocator, hive, reg_path, reg_value_access_token) catch continue;
        const token = token_optional orelse continue;
        defer allocator.free(token);
        return tokenAllowsStructuredLogging(allocator, token, now);
    }
    return false;
}

/// Online hosts require LastLicenseVerifiedAt within 30 days. AirGapped skips stamp check.
pub fn commercialLicenseTrustOK(allocator: std.mem.Allocator, hives: []const windows.HKEY, now: i64) bool {
    if (isAirGappedConfigured(hives)) return true;
    const stamp_optional = readLastLicenseVerifiedAt(allocator, hives) orelse return false;
    defer allocator.free(stamp_optional);
    return licenseVerifiedWithinMaxAge(stamp_optional, now);
}

fn isAirGappedConfigured(hives: []const windows.HKEY) bool {
    if (registry.queryDwordOptionalWithFallback(policy_hives[0..], policy_path, reg_value_air_gapped) catch null) |value| {
        return value != 0;
    }
    if (registry.queryDwordOptionalWithFallback(hives, reg_path, reg_value_air_gapped) catch null) |value| {
        return value != 0;
    }
    return false;
}

fn readLastLicenseVerifiedAt(allocator: std.mem.Allocator, hives: []const windows.HKEY) ?[]u8 {
    if (registry.queryStringWithFallback(allocator, hives, reg_path, reg_value_last_license_verified_at)) |value| {
        return value;
    } else |_| {}
    return null;
}

const license_verify_max_age_seconds: i64 = 30 * 24 * 60 * 60;

/// Pure helper: RFC3339 UTC stamp within 30d of now. Empty/invalid → false.
pub fn licenseVerifiedWithinMaxAge(stamp_rfc3339: []const u8, now: i64) bool {
    const stamp = parseRfc3339UtcSeconds(std.mem.trim(u8, stamp_rfc3339, " \t\r\n\x00")) orelse return false;
    return now <= stamp +| license_verify_max_age_seconds;
}

fn parseRfc3339UtcSeconds(raw: []const u8) ?i64 {
    // Expect YYYY-MM-DDTHH:MM:SSZ or with numeric offset / fractional seconds truncated.
    if (raw.len < 20) return null;
    const year = parseFixedInt(raw[0..4]) orelse return null;
    if (raw[4] != '-') return null;
    const month = parseFixedInt(raw[5..7]) orelse return null;
    if (raw[7] != '-') return null;
    const day = parseFixedInt(raw[8..10]) orelse return null;
    if (raw[10] != 'T' and raw[10] != 't') return null;
    const hour = parseFixedInt(raw[11..13]) orelse return null;
    if (raw[13] != ':') return null;
    const minute = parseFixedInt(raw[14..16]) orelse return null;
    if (raw[16] != ':') return null;
    const second = parseFixedInt(raw[17..19]) orelse return null;

    var idx: usize = 19;
    // Skip fractional seconds.
    if (idx < raw.len and raw[idx] == '.') {
        idx += 1;
        while (idx < raw.len and raw[idx] >= '0' and raw[idx] <= '9') : (idx += 1) {}
    }

    var offset_seconds: i64 = 0;
    if (idx >= raw.len) return null;
    if (raw[idx] == 'Z' or raw[idx] == 'z') {
        idx += 1;
    } else if (raw[idx] == '+' or raw[idx] == '-') {
        const sign: i64 = if (raw[idx] == '-') -1 else 1;
        idx += 1;
        if (idx + 4 > raw.len) return null;
        const off_h = parseFixedInt(raw[idx .. idx + 2]) orelse return null;
        idx += 2;
        if (idx < raw.len and raw[idx] == ':') idx += 1;
        if (idx + 2 > raw.len) return null;
        const off_m = parseFixedInt(raw[idx .. idx + 2]) orelse return null;
        idx += 2;
        offset_seconds = sign * ((@as(i64, @intCast(off_h)) * 60 + @as(i64, @intCast(off_m))) * 60);
    } else return null;
    if (idx != raw.len) return null;

    const days = civilDaysFromYmd(year, month, day) orelse return null;
    const day_seconds: i64 = @as(i64, @intCast(hour)) * 3600 + @as(i64, @intCast(minute)) * 60 + @as(i64, @intCast(second));
    // Unix epoch 1970-01-01
    const unix = days * 86400 + day_seconds - offset_seconds;
    return unix;
}

fn parseFixedInt(digits: []const u8) ?u32 {
    var value: u32 = 0;
    for (digits) |c| {
        if (c < '0' or c > '9') return null;
        value = value * 10 + (c - '0');
    }
    return value;
}

fn civilDaysFromYmd(year: u32, month: u32, day: u32) ?i64 {
    if (month < 1 or month > 12 or day < 1 or day > 31) return null;
    // Howard Hinnant civil_from_days inverse (days since 1970-01-01).
    var y: i64 = @as(i64, @intCast(year));
    const m: i64 = @as(i64, @intCast(month));
    const d: i64 = @as(i64, @intCast(day));
    y -= @intFromBool(m <= 2);
    const era: i64 = @divTrunc(y, 400) - @intFromBool(y < 0);
    const yoe: i64 = y - era * 400;
    const doy: i64 = @divTrunc((153 * (m + @as(i64, if (m > 2) -3 else 9)) + 2), 5) + d - 1;
    const doe: i64 = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

pub fn tokenAllowsStructuredLogging(allocator: std.mem.Allocator, raw_token: []const u8, now: i64) bool {
    var segments = std.mem.splitScalar(u8, std.mem.trim(u8, raw_token, " \t\r\n\x00"), '.');
    _ = segments.next() orelse return false;
    const encoded_payload = segments.next() orelse return false;
    _ = segments.next() orelse return false;
    if (segments.next() != null) return false;

    const payload_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(encoded_payload) catch return false;
    const payload = allocator.alloc(u8, payload_len) catch return false;
    defer allocator.free(payload);
    std.base64.url_safe_no_pad.Decoder.decode(payload, encoded_payload) catch return false;

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, payload, .{}) catch return false;
    defer parsed.deinit();
    const claims = switch (parsed.value) {
        .object => |object| object,
        else => return false,
    };

    if (claims.get("tmp")) |temporary| {
        if (temporary != .bool or temporary.bool) return false;
    }

    if (!claimsAllowStructuredLogging(claims)) return false;

    if (claims.get("nbf")) |not_before| {
        const timestamp = jsonInteger(not_before) orelse return false;
        if (timestamp > now) return false;
    }
    const expires = jsonInteger(claims.get("exp") orelse return false) orelse return false;
    const grace_seconds: i64 = 7 * 24 * 60 * 60;
    return now <= expires +| grace_seconds;
}

fn claimsAllowStructuredLogging(claims: std.json.ObjectMap) bool {
    // Match Go common/token + licensing: lic is string or []string; audit/compliance/governance unlock SIEM.
    if (claims.get("lic")) |license_value| {
        if (licenseValueAllowsStructuredLogging(license_value)) return true;
        // Empty lic falls through to plan.
        if (licenseValueHasEntries(license_value)) return false;
    }
    const plan_value = claims.get("plan") orelse return false;
    return licenseValueAllowsStructuredLogging(plan_value);
}

fn licenseValueHasEntries(value: std.json.Value) bool {
    return switch (value) {
        .string => |s| std.mem.trim(u8, s, " \t\r\n").len != 0,
        .array => |items| items.items.len != 0,
        else => true,
    };
}

fn licenseValueAllowsStructuredLogging(value: std.json.Value) bool {
    return switch (value) {
        .string => |s| entitlementAllowsStructuredLogging(s),
        .array => |items| blk: {
            for (items.items) |item| {
                if (item != .string) continue;
                if (entitlementAllowsStructuredLogging(item.string)) break :blk true;
            }
            break :blk false;
        },
        else => false,
    };
}

fn entitlementAllowsStructuredLogging(raw: []const u8) bool {
    const entitlement = std.mem.trim(u8, raw, " \t\r\n");
    return std.ascii.eqlIgnoreCase(entitlement, "audit") or
        std.ascii.eqlIgnoreCase(entitlement, "compliance") or
        std.ascii.eqlIgnoreCase(entitlement, "governance");
}

fn jsonInteger(value: std.json.Value) ?i64 {
    return switch (value) {
        .integer => |integer| integer,
        else => null,
    };
}

const RegistrySource = struct {
    hive: windows.HKEY,
    path: []const u8,
};

fn hiveIsLocalMachine(hive: windows.HKEY) bool {
    return hive == windows.HKEY_LOCAL_MACHINE;
}

/// Policies beat Preferences in the same hive. HKLM beats HKCU.
/// Order: HKLM Policies → HKLM Preferences → HKCU Policies → HKCU Preferences.
/// Community preference hives are HKCU only, so HKLM Preferences is skipped.
/// Policies roots are omitted unless AllowsMachinePolicy (Governance entitlement).
fn collectPolicyThenPrefSources(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY, out: *[8]RegistrySource) []const RegistrySource {
    var n: usize = 0;
    if (allowsMachinePolicy(allocator)) {
        out[n] = .{ .hive = windows.HKEY_LOCAL_MACHINE, .path = policy_path };
        n += 1;
        for (pref_hives) |hive| {
            if (!hiveIsLocalMachine(hive)) {
                out[n] = .{ .hive = hive, .path = policy_path };
                n += 1;
            }
            out[n] = .{ .hive = hive, .path = reg_path };
            n += 1;
        }
        return out[0..n];
    }
    for (pref_hives) |hive| {
        out[n] = .{ .hive = hive, .path = reg_path };
        n += 1;
    }
    return out[0..n];
}

fn queryDwordPolicyThenPref(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY, value_name: []const u8) !?u32 {
    var buf: [8]RegistrySource = undefined;
    for (collectPolicyThenPrefSources(allocator, pref_hives, &buf)) |src| {
        if (try registry.queryDwordOptional(src.hive, src.path, value_name)) |value| return value;
    }
    return null;
}

fn queryStringPolicyThenPref(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY, value_name: []const u8) !?[]u8 {
    var buf: [8]RegistrySource = undefined;
    for (collectPolicyThenPrefSources(allocator, pref_hives, &buf)) |src| {
        const value = registry.queryString(allocator, src.hive, src.path, value_name) catch continue;
        return value;
    }
    return null;
}

fn queryMultiPolicyThenPref(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY, value_name: []const u8) !?[]const []const u8 {
    var buf: [8]RegistrySource = undefined;
    for (collectPolicyThenPrefSources(allocator, pref_hives, &buf)) |src| {
        if (try registry.queryMultiStringOptional(allocator, src.hive, src.path, value_name)) |value| return value;
    }
    return null;
}

const LoadedMinimumAge = struct {
    minutes: ?u64,
    machine_policy: bool,
};

fn sourceIsMachinePolicy(src: RegistrySource) bool {
    return hiveIsLocalMachine(src.hive) and std.mem.eql(u8, src.path, policy_path);
}

fn loadMinimumAgeMinutes(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY) !LoadedMinimumAge {
    var buf: [8]RegistrySource = undefined;
    for (collectPolicyThenPrefSources(allocator, pref_hives, &buf)) |src| {
        if (try registry.queryQwordOptional(src.hive, src.path, reg_value_npm_module_minimum_age)) |value| {
            return .{ .minutes = value, .machine_policy = sourceIsMachinePolicy(src) };
        }
        if (try registry.queryDwordOptional(src.hive, src.path, reg_value_npm_module_minimum_age)) |value| {
            return .{ .minutes = @as(u64, value), .machine_policy = sourceIsMachinePolicy(src) };
        }
        const raw = registry.queryString(allocator, src.hive, src.path, reg_value_npm_module_minimum_age) catch continue;
        defer allocator.free(raw);
        if (parseMinimumAgeMinutes(raw)) |value| {
            return .{ .minutes = value, .machine_policy = sourceIsMachinePolicy(src) };
        }
    }
    return .{ .minutes = null, .machine_policy = false };
}

const LoadedBool = struct {
    value: bool,
    machine_policy: bool,
};

fn loadPolicyOrPrefBoolSource(allocator: std.mem.Allocator, config_hives: []const windows.HKEY, value_name: []const u8) !LoadedBool {
    var buf: [8]RegistrySource = undefined;
    for (collectPolicyThenPrefSources(allocator, config_hives, &buf)) |src| {
        if (try registry.queryDwordOptional(src.hive, src.path, value_name)) |value| {
            return .{ .value = value != 0, .machine_policy = sourceIsMachinePolicy(src) };
        }
    }
    return .{ .value = false, .machine_policy = false };
}

fn loadPolicyOrPrefBool(allocator: std.mem.Allocator, config_hives: []const windows.HKEY, value_name: []const u8) !bool {
    return (try loadPolicyOrPrefBoolSource(allocator, config_hives, value_name)).value;
}

pub fn loadPolicyOrPrefMulti(allocator: std.mem.Allocator, value_name: []const u8) ![]const []const u8 {
    return (try queryMultiPolicyThenPref(allocator, registry.preferenceHives(), value_name)) orelse
        allocator.alloc([]const u8, 0);
}

pub fn freeMulti(allocator: std.mem.Allocator, values: []const []const u8) void {
    for (values) |value| allocator.free(value);
    allocator.free(values);
}

/// Returns installs/vX for the configured active version, or null when unset/missing.
pub fn activeVersionInstallDir(allocator: std.mem.Allocator, install_root: []const u8) !?[]u8 {
    const config_hives = registry.preferenceHives();
    const raw_version = registry.queryStringWithFallback(allocator, config_hives, reg_path, reg_value_version) catch return null;
    defer allocator.free(raw_version);

    const trimmed = std.mem.trim(u8, raw_version, " \t\r\n");
    if (trimmed.len == 0) return null;

    const version = try resolver.normalizeVersionSpec(allocator, trimmed);
    defer allocator.free(version);
    if (version.len == 0) return null;

    const version_dir_name = try std.fmt.allocPrint(allocator, "v{s}", .{version});
    defer allocator.free(version_dir_name);

    const version_dir = try std.fs.path.join(allocator, &.{ install_root, version_dir_name });
    errdefer allocator.free(version_dir);

    std.fs.accessAbsolute(version_dir, .{}) catch {
        allocator.free(version_dir);
        return null;
    };

    return version_dir;
}

pub fn loadInstallRoot(allocator: std.mem.Allocator) ![]u8 {
	const config_hives = registry.preferenceHives();
	const raw_root = (try queryStringPolicyThenPref(allocator, config_hives, reg_value_root)) orelse
		try allocator.dupe(u8, default_root);
	defer allocator.free(raw_root);

	return expandEnv(allocator, raw_root);
}

/// Fixed per-user runtime directory for .shim, .nodejs, proxy.exe, .sync, .cache, .verify.
/// Not derived from InstallRoot — custom version storage must not relocate PATH shims.
pub fn loadDataRoot(allocator: std.mem.Allocator) ![]u8 {
	const lad = std.process.getEnvVarOwned(allocator, "LOCALAPPDATA") catch return error.InvalidDataRoot;
	defer allocator.free(lad);
	const trimmed = std.mem.trim(u8, lad, " \t\r\n");
	if (trimmed.len == 0) return error.InvalidDataRoot;
	return try std.fs.path.join(allocator, &.{ trimmed, "Author Software", "nvm" });
}

pub fn deinitConfig(allocator: std.mem.Allocator, cfg: ShimConfig) void {
    allocator.free(cfg.root);
    allocator.free(cfg.active_version);
    for (cfg.auto_detect) |value| allocator.free(value);
    allocator.free(cfg.auto_detect);
    for (cfg.aliases) |value| allocator.free(value);
    allocator.free(cfg.aliases);
    if (cfg.npm_registry_fallback) |value| allocator.free(value);
}

pub fn resolveConfiguredNode(allocator: std.mem.Allocator, cfg: ShimConfig, override_version: ?[]const u8) !ResolvedNode {
    var requested_version: []const u8 = cfg.active_version;
    var version_source: []const u8 = "system_default";
    var detected_version: ?[]u8 = null;

    if (cfg.auto_use) {
        if (try detectVersionFromCwd(allocator, cfg.auto_detect)) |detected| {
            detected_version = detected.version;
            requested_version = detected.version;
            version_source = detected.source;
        }
    }

    if (override_version) |value| {
        requested_version = value;
        version_source = "override";
    }

    last_resolution_spec = requested_version;

    if (requested_version.len == 0) {
        if (detected_version) |value| allocator.free(value);
        return error.NoActiveVersion;
    }

    const effective_version = selectEffectiveVersion(cfg.aliases, requested_version);
    const resolved_version = resolveVersionForConfig(allocator, cfg, effective_version, detected_version != null) catch |err| switch (err) {
        error.UnsupportedVersionSpec => blk: {
            if (detected_version) |value| {
                allocator.free(value);
                detected_version = null;
            }
            if (cfg.active_version.len == 0) {
                if (!hasInstalledVersions(cfg.root)) return error.NoVersionsInstalled;
                return err;
            }
            requested_version = cfg.active_version;
            version_source = "system_default";
            const fallback_effective = selectEffectiveVersion(cfg.aliases, requested_version);
            break :blk try resolveVersionForConfig(allocator, cfg, fallback_effective, false);
        },
        else => return err,
    };
    errdefer if (resolved_version) |value| allocator.free(value);

    const node_bin = if (resolved_version) |value|
        try resolveNodeBinaryPath(allocator, cfg.root, value)
    else
        null;
    errdefer if (node_bin) |value| allocator.free(value);

    return .{
        .requested_version = requested_version,
        .effective_version = effective_version,
        .version_source = version_source,
        .detected_version = detected_version,
        .resolved_version = resolved_version,
        .node_bin = node_bin,
    };
}

/// True when cwd-relative path is a symlink/junction/mount-point. Missing paths
/// are not reparse points. Encode failures fail closed (treated as reparse) so
/// we skip rather than follow an unreadable planted link.
fn cwdEntryIsReparsePoint(allocator: std.mem.Allocator, name: []const u8) bool {
    const path_w = std.unicode.utf8ToUtf16LeAllocZ(allocator, name) catch return true;
    defer allocator.free(path_w);
    const attrs = windows.kernel32.GetFileAttributesW(path_w.ptr);
    if (attrs == windows.INVALID_FILE_ATTRIBUTES) return false;
    return (attrs & 0x400) != 0; // FILE_ATTRIBUTE_REPARSE_POINT
}

pub fn detectVersionFromCwd(allocator: std.mem.Allocator, detect_files: []const []const u8) !?DetectedVersion {
    for (detect_files) |file_name| {
        // Refuse planted symlink detect files (GHSA-j6ch-mq5c-3h4x class).
        if (cwdEntryIsReparsePoint(allocator, file_name)) continue;

        const raw = std.fs.cwd().readFileAlloc(allocator, file_name, 1024 * 1024) catch continue;
        defer allocator.free(raw);

        const lower_name = try std.ascii.allocLowerString(allocator, file_name);
        defer allocator.free(lower_name);

        if (std.mem.eql(u8, lower_name, "package.json") or std.mem.eql(u8, lower_name, "package-lock.json")) {
            if (try extractPackageNodeEngine(allocator, raw)) |spec| {
                defer allocator.free(spec);
                const normalized = resolver.normalizeVersionSpec(allocator, spec) catch continue;
                if (normalized.len > 0) {
                    return .{ .version = normalized, .source = file_name };
                }
                allocator.free(normalized);
            }
            continue;
        }

        const spec = std.mem.trim(u8, raw, " \t\r\n");
        if (spec.len == 0) continue;
        const normalized = resolver.normalizeVersionSpec(allocator, spec) catch continue;
        if (normalized.len > 0) {
            return .{ .version = normalized, .source = file_name };
        }
        allocator.free(normalized);
    }

    return null;
}

fn resolveVersionForConfig(
    allocator: std.mem.Allocator,
    cfg: ShimConfig,
    spec: []const u8,
    allow_named_catalog: bool,
) !?[]u8 {
    const active_version: ?[]const u8 = if (cfg.active_version.len > 0) cfg.active_version else null;

    if (try resolver.resolveInstalledVersionSpec(allocator, cfg.root, spec, null, active_version)) |installed| {
        return installed;
    }

    if (!allow_named_catalog and resolver.isNamedAliasSpec(spec)) {
        if (!hasInstalledVersions(cfg.root)) return error.NoVersionsInstalled;
        return error.UnsupportedVersionSpec;
    }

    const json_output = execNvmCapture(allocator, &.{ "list", "releases", "--json", "--no-limit" }) catch null;
    if (json_output) |output| {
        defer allocator.free(output);
        return resolver.resolveInstalledVersionSpec(allocator, cfg.root, spec, output, active_version);
    }

    const output = execNvmCapture(allocator, &.{ "list", "available" }) catch return null;
    defer allocator.free(output);

    return resolver.resolveInstalledVersionSpec(allocator, cfg.root, spec, output, active_version);
}

pub fn resolveInstalledVersionSpec(allocator: std.mem.Allocator, root: []const u8, spec: []const u8) !?[]u8 {
    if (try resolver.resolveInstalledVersionSpec(allocator, root, spec, null, null)) |installed| {
        return installed;
    }

    const json_output = execNvmCapture(allocator, &.{ "list", "releases", "--json", "--no-limit" }) catch null;
    if (json_output) |output| {
        defer allocator.free(output);
        if (try resolver.resolveInstalledVersionSpec(allocator, root, spec, output, null)) |installed| {
            return installed;
        }
    }

    const output = execNvmCapture(allocator, &.{ "list", "available" }) catch return null;
    defer allocator.free(output);

    return resolver.resolveInstalledVersionSpec(allocator, root, spec, output, null);
}

pub fn resolveNodeBinaryPath(allocator: std.mem.Allocator, primary_root: []const u8, version: []const u8) !?[]u8 {
    if (try tryNodePathAtRoot(allocator, primary_root, version)) |path| return path;

    const local_appdata = std.process.getEnvVarOwned(allocator, "LOCALAPPDATA") catch null;
    defer if (local_appdata) |value| allocator.free(value);
    if (local_appdata) |lad| {
        const legacy_root = try std.fs.path.join(allocator, &.{ lad, "nvm" });
        defer allocator.free(legacy_root);
        if (try tryNodePathAtRoot(allocator, legacy_root, version)) |path| return path;

        const legacy_installs = try std.fs.path.join(allocator, &.{ lad, "nvm", "installs" });
        defer allocator.free(legacy_installs);
        if (try tryNodePathAtRoot(allocator, legacy_installs, version)) |path| return path;
    }

    const nvm_home = std.process.getEnvVarOwned(allocator, "NVM_HOME") catch null;
    defer if (nvm_home) |value| allocator.free(value);
    if (nvm_home) |path| {
        if (try tryNodePathAtRoot(allocator, path, version)) |node_path| return node_path;
    }

    return null;
}

pub fn resolveUserAlias(aliases: []const []const u8, version: []const u8) ?[]const u8 {
    const wanted = std.mem.trim(u8, version, " \t\r\n");
    if (wanted.len == 0) return null;

    for (aliases) |pair| {
        const eq_index = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const name = std.mem.trim(u8, pair[0..eq_index], " \t\r\n");
        const target = std.mem.trim(u8, pair[eq_index + 1 ..], " \t\r\n");

        if (name.len == 0 or target.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(name, wanted)) return target;
    }

    return null;
}

pub fn selectEffectiveVersion(aliases: []const []const u8, requested: []const u8) []const u8 {
    return resolveUserAlias(aliases, requested) orelse requested;
}

pub const NvmCommandOutcome = union(enum) {
    ok,
    exe_not_found,
    spawn_failed: []u8,
    install_failed: u32,
};

const nvm_capture_env = "NVM_SHIM_NVM_CAPTURE";

fn nvmCaptureAlreadyActive(allocator: std.mem.Allocator) bool {
    const value = std.process.getEnvVarOwned(allocator, nvm_capture_env) catch return false;
    defer allocator.free(value);
    return value.len > 0;
}

fn nvmCaptureEnvMap(allocator: std.mem.Allocator) !std.process.EnvMap {
    var env_map = try std.process.getEnvMap(allocator);
    errdefer env_map.deinit();
    try env_map.put(nvm_capture_env, "1");
    return env_map;
}

pub fn runNvmExecutable(allocator: std.mem.Allocator, exe_path: []const u8, nvm_args: []const []const u8) !NvmCommandOutcome {
    if (nvmCaptureAlreadyActive(allocator)) return .{ .spawn_failed = try allocator.dupe(u8, exe_path) };
    if (std.fs.path.dirname(exe_path)) |dir| {
        if (isActivationShimDirectory(dir)) return .exe_not_found;
    }
    std.fs.accessAbsolute(exe_path, .{}) catch return .exe_not_found;

    var argv = try allocator.alloc([]const u8, nvm_args.len + 1);
    defer allocator.free(argv);
    argv[0] = exe_path;
    for (nvm_args, 0..) |arg, i| {
        argv[i + 1] = arg;
    }

    var env_map = nvmCaptureEnvMap(allocator) catch {
        return .{ .spawn_failed = try allocator.dupe(u8, exe_path) };
    };
    defer env_map.deinit();

    var child = std.process.Child.init(argv, allocator);
    child.env_map = &env_map;
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Inherit;
    child.stderr_behavior = .Inherit;

    child.spawn() catch {
        return .{ .spawn_failed = try allocator.dupe(u8, exe_path) };
    };
    const term = child.wait() catch {
        return .{ .spawn_failed = try allocator.dupe(u8, exe_path) };
    };
    switch (term) {
        .Exited => |code| {
            if (code == 0) return .ok;
            return .{ .install_failed = code };
        },
        else => return .{ .install_failed = 1 },
    }
}

pub fn runNvmCommand(allocator: std.mem.Allocator, nvm_args: []const []const u8) !NvmCommandOutcome {
    simulateNvmCommandLookup(allocator);

    const nvm_exe = resolveNvmExePath(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .exe_not_found,
    };
    defer allocator.free(nvm_exe);
    return runNvmExecutable(allocator, nvm_exe, nvm_args);
}

/// True for the shim activation directories that must never be treated as ProgramRoot.
/// `.nodejs` is a junction to `.shim`; a proxy copy named nvm.exe can live there.
pub fn isActivationShimDirectory(path: []const u8) bool {
    const trimmed = std.mem.trimRight(u8, path, "\\/");
    if (trimmed.len == 0) return false;
    const base = std.fs.path.basename(trimmed);
    return std.ascii.eqlIgnoreCase(base, ".shim") or std.ascii.eqlIgnoreCase(base, ".nodejs");
}

fn tryAcceptProgramRoot(allocator: std.mem.Allocator, root: []const u8) !?[]u8 {
    const trimmed = std.mem.trimRight(u8, std.mem.trim(u8, root, " \t\r\n\""), "\\/");
    if (trimmed.len == 0) return null;
    if (isActivationShimDirectory(trimmed)) return null;

    const nvm_exe = try std.fs.path.join(allocator, &.{ trimmed, "nvm.exe" });
    defer allocator.free(nvm_exe);
    if (isActivationShimDirectory(std.fs.path.dirname(nvm_exe) orelse return null)) return null;
    std.fs.accessAbsolute(nvm_exe, .{}) catch return null;
    return try allocator.dupe(u8, trimmed);
}

fn tryAcceptProgramRootOwned(allocator: std.mem.Allocator, root: []u8) !?[]u8 {
    defer allocator.free(root);
    return tryAcceptProgramRoot(allocator, root);
}

fn nvmHomeFromRegistry(allocator: std.mem.Allocator) !?[]u8 {
    const raw = registry.queryString(allocator, windows.HKEY_CURRENT_USER, "Environment", "NVM_HOME") catch return null;
    defer allocator.free(raw);
    const expanded = try expandEnv(allocator, raw);
    errdefer allocator.free(expanded);
    if (try tryAcceptProgramRoot(allocator, expanded)) |root| {
        allocator.free(expanded);
        return root;
    }
    allocator.free(expanded);
    return null;
}

fn nvmHomeFromPath(allocator: std.mem.Allocator) !?[]u8 {
    const path_env = std.process.getEnvVarOwned(allocator, "PATH") catch return null;
    defer allocator.free(path_env);

    var it = std.mem.splitScalar(u8, path_env, ';');
    while (it.next()) |segment| {
        const trimmed = std.mem.trim(u8, segment, " \t\r\n\"");
        if (trimmed.len == 0) continue;
        if (try tryAcceptProgramRoot(allocator, trimmed)) |root| return root;
    }
    return null;
}

/// ProgramRoot holds nvm.exe and utils\*. Prefer NVM_HOME, then self layout, then default LOCALAPPDATA path.
/// Never treat `.shim` / `.nodejs` as ProgramRoot: those directories can contain a proxy named nvm.exe.
pub fn resolveProgramRoot(allocator: std.mem.Allocator) ![]u8 {
    if (std.process.getEnvVarOwned(allocator, "NVM_HOME")) |home| {
        defer allocator.free(home);
        if (try tryAcceptProgramRoot(allocator, home)) |root| return root;
    } else |_| {}

    if (try nvmHomeFromRegistry(allocator)) |root| return root;

    const self_path = try std.fs.selfExePathAlloc(allocator);
    defer allocator.free(self_path);
    const self_dir = std.fs.path.dirname(self_path) orelse return error.ProgramRootNotFound;
    const self_base = std.fs.path.basename(self_path);
    const self_dir_base = std.fs.path.basename(self_dir);
    const self_in_shim = isActivationShimDirectory(self_dir);

    // utils\reshim.exe / utils\proxy.exe → ProgramRoot = parent(utils)
    if (std.ascii.eqlIgnoreCase(self_dir_base, "utils")) {
        if (std.fs.path.dirname(self_dir)) |root| {
            if (try tryAcceptProgramRoot(allocator, root)) |accepted| return accepted;
        }
    }

    // Real nvm.exe lives in ProgramRoot. A proxy copied to .shim\nvm.exe must not win.
    if (!self_in_shim and std.ascii.eqlIgnoreCase(self_base, "nvm.exe")) {
        if (try tryAcceptProgramRoot(allocator, self_dir)) |accepted| return accepted;
    }

    // Sibling nvm.exe is valid only outside the activation shim directories.
    if (!self_in_shim) {
        if (try tryAcceptProgramRoot(allocator, self_dir)) |accepted| return accepted;
    }

    // Parent of self_dir (DataRoot\.shim → DataRoot when it equals ProgramRoot)
    if (std.fs.path.dirname(self_dir)) |parent| {
        if (try tryAcceptProgramRoot(allocator, parent)) |accepted| return accepted;
    }

    if (std.process.getEnvVarOwned(allocator, "LOCALAPPDATA")) |lad| {
        defer allocator.free(lad);
        const root = try std.fs.path.join(allocator, &.{ lad, "Author Software", "nvm" });
        if (try tryAcceptProgramRootOwned(allocator, root)) |accepted| return accepted;
    } else |_| {}

    if (try nvmHomeFromPath(allocator)) |root| return root;

    return error.ProgramRootNotFound;
}

pub fn resolveNvmExePath(allocator: std.mem.Allocator) ![]u8 {
    const root = try resolveProgramRoot(allocator);
    defer allocator.free(root);
    if (isActivationShimDirectory(root)) return error.ProgramRootNotFound;
    const nvm_exe = try std.fs.path.join(allocator, &.{ root, "nvm.exe" });
    errdefer allocator.free(nvm_exe);
    if (isActivationShimDirectory(std.fs.path.dirname(nvm_exe) orelse return error.ProgramRootNotFound)) {
        return error.ProgramRootNotFound;
    }
    try std.fs.accessAbsolute(nvm_exe, .{});
    return nvm_exe;
}

pub fn resolveReshimExePath(allocator: std.mem.Allocator) ![]u8 {
    const root = try resolveProgramRoot(allocator);
    defer allocator.free(root);
    const reshim = try std.fs.path.join(allocator, &.{ root, "utils", "reshim.exe" });
    errdefer allocator.free(reshim);
    try std.fs.accessAbsolute(reshim, .{});
    return reshim;
}

pub fn resolveSyncExePath(allocator: std.mem.Allocator) ![]u8 {
    const root = try resolveProgramRoot(allocator);
    defer allocator.free(root);
    const sync_exe = try std.fs.path.join(allocator, &.{ root, "utils", "sync.exe" });
    errdefer allocator.free(sync_exe);
    try std.fs.accessAbsolute(sync_exe, .{});
    return sync_exe;
}

pub fn autoInstallVersion(allocator: std.mem.Allocator, version: []const u8) !NvmCommandOutcome {
    return runNvmCommand(allocator, &.{ "install", version });
}

pub const EnsureInstalledNodeError = error{
    NodeNotFound,
    AutoInstallCancelled,
    OutOfMemory,
};

/// Prompt/auto-install when the resolved Node is missing (shim + proxy).
/// Updates `resolved` in place. Caller maps NodeNotFound / AutoInstallCancelled to UI exits.
pub fn ensureInstalledNode(
    allocator: std.mem.Allocator,
    cfg: ShimConfig,
    override_version: ?[]const u8,
    resolved: *ResolvedNode,
) EnsureInstalledNodeError!void {
    if (resolved.resolved_version == null) {
        try autoInstallMissing(allocator, cfg, override_version, resolved, resolved.effective_version);
        if (resolved.resolved_version == null) return error.NodeNotFound;
    }

    if (resolved.node_bin == null) {
        const version = resolved.resolved_version orelse return error.NodeNotFound;
        try autoInstallMissing(allocator, cfg, override_version, resolved, version);
        if (resolved.node_bin == null) return error.NodeNotFound;
    }
}

fn autoInstallMissing(
    allocator: std.mem.Allocator,
    cfg: ShimConfig,
    override_version: ?[]const u8,
    resolved: *ResolvedNode,
    version: []const u8,
) EnsureInstalledNodeError!void {
    if (!cfg.auto_install or override_version != null) return error.NodeNotFound;
    if (cfg.auto_install_prompt) {
        const ok = confirmAutoInstall(allocator, version) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => errors.reportAutoInstallFailure(.{ .prompt_failed = version }),
        };
        if (!ok) return error.AutoInstallCancelled;
    }

    const install_version = try allocator.dupe(u8, version);
    defer allocator.free(install_version);

    switch (try autoInstallVersion(allocator, install_version)) {
        .ok => {},
        .exe_not_found => errors.reportAutoInstallFailure(.nvm_exe_not_found),
        .spawn_failed => |path| {
            defer allocator.free(path);
            errors.reportAutoInstallFailure(.{ .spawn_failed = .{ .version = install_version, .path = path } });
        },
        .install_failed => |code| errors.reportAutoInstallFailure(.{ .install_failed = .{ .version = install_version, .exit_code = code } }),
    }
    const next = resolveConfiguredNode(allocator, cfg, override_version) catch
        errors.reportAutoInstallFailure(.{ .unresolved_after_install = install_version });
    resolved.deinit(allocator);
    resolved.* = next;
}

const std_input_handle: u32 = @bitCast(@as(i32, -10));
extern "kernel32" fn GetStdHandle(nStdHandle: u32) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GetConsoleMode(hConsoleHandle: ?*anyopaque, lpMode: *u32) callconv(.winapi) i32;

fn stdinIsConsole() bool {
    const handle = GetStdHandle(std_input_handle) orelse return false;
    if (@intFromPtr(handle) == std.math.maxInt(usize)) return false;
    var mode: u32 = 0;
    return GetConsoleMode(handle, &mode) != 0;
}

fn confirmAutoInstall(allocator: std.mem.Allocator, version: []const u8) !bool {
    if (!stdinIsConsole()) return error.NotAConsole;

    const prompt = try std.fmt.allocPrint(allocator, "Node.js v{s} is not installed. Install now? [y/N]: ", .{version});
    defer allocator.free(prompt);

    std.debug.print("{s}", .{prompt});

    var stdin_file = std.fs.File.stdin();
    var read_buf: [256]u8 = undefined;
    var reader = stdin_file.reader(&read_buf);
    const raw_line: []const u8 = reader.interface.takeDelimiterInclusive('\n') catch |err| switch (err) {
        error.EndOfStream => "",
        else => return err,
    };
    const line = std.mem.trim(u8, raw_line, " \t\r\n");

    // Explicit affirmative only (DI-03). Empty / unknown → no.
    if (std.ascii.eqlIgnoreCase(line, "y") or std.ascii.eqlIgnoreCase(line, "yes")) return true;
    return false;
}

pub fn shouldCheckPackageManagerMismatch(source: []const u8, action: PackageManagerMismatchAction) bool {
    if (action == .ignore) return false;
    return std.ascii.eqlIgnoreCase(source, "package.json") or std.ascii.eqlIgnoreCase(source, "package-lock.json");
}

pub fn detectPackageManagerConstraintFromFile(allocator: std.mem.Allocator, file_name: []const u8) !?PackageManagerConstraint {
    if (!(std.ascii.eqlIgnoreCase(file_name, "package.json") or std.ascii.eqlIgnoreCase(file_name, "package-lock.json"))) {
        return null;
    }

    if (cwdEntryIsReparsePoint(allocator, file_name)) return null;

    const raw = std.fs.cwd().readFileAlloc(allocator, file_name, 1024 * 1024) catch return null;
    defer allocator.free(raw);

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return null;
    defer parsed.deinit();

    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return null,
    };

    if (obj.get("devEngines")) |dev_engines_val| {
        if (dev_engines_val == .object) {
            if (dev_engines_val.object.get("packageManager")) |pm_val| {
                if (pm_val == .object) {
                    const name_val = pm_val.object.get("name") orelse return null;
                    const version_val = pm_val.object.get("version") orelse return null;

                    if (name_val != .string or version_val != .string) {
                        return null;
                    }

                    const required_spec = std.mem.trim(u8, version_val.string, " \t\r\n");
                    if (required_spec.len == 0) return null;

                    return .{
                        .name = try allocator.dupe(u8, name_val.string),
                        .version_spec = try allocator.dupe(u8, required_spec),
                    };
                }
            }
        }
    }

    return null;
}

/// Maps an invoked command to the package manager named in package.json.
/// npx ships with npm, yarnpkg is yarn, and pnpx/pnx are pnpm runners.
pub fn canonicalPackageManagerName(command_name: []const u8) []const u8 {
    if (std.ascii.eqlIgnoreCase(command_name, "npx")) return "npm";
    if (std.ascii.eqlIgnoreCase(command_name, "yarnpkg")) return "yarn";
    if (std.ascii.eqlIgnoreCase(command_name, "pnpx") or std.ascii.eqlIgnoreCase(command_name, "pnx")) return "pnpm";
    return command_name;
}

pub fn packageManagerNamesMatch(required_name: []const u8, invoked_name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(
        canonicalPackageManagerName(required_name),
        canonicalPackageManagerName(invoked_name),
    );
}

pub fn resolvePackageManagerVersion(allocator: std.mem.Allocator, node_bin: []const u8, command_name: []const u8, command_path: []const u8) !?[]u8 {
    const node_install_dir = std.fs.path.dirname(node_bin) orelse return null;

    const package_name = canonicalPackageManagerName(command_name);
    const package_json = try std.fs.path.join(allocator, &.{ node_install_dir, "node_modules", package_name, "package.json" });
    defer allocator.free(package_json);

    const raw = std.fs.cwd().readFileAlloc(allocator, package_json, 1024 * 1024) catch {
        return try resolvePackageManagerVersionFromCommand(allocator, node_install_dir, command_path);
    };
    defer allocator.free(raw);

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch {
        return try resolvePackageManagerVersionFromCommand(allocator, node_install_dir, command_path);
    };
    defer parsed.deinit();

    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return try resolvePackageManagerVersionFromCommand(allocator, node_install_dir, command_path),
    };

    const version_val = obj.get("version") orelse return try resolvePackageManagerVersionFromCommand(allocator, node_install_dir, command_path);
    if (version_val != .string) return try resolvePackageManagerVersionFromCommand(allocator, node_install_dir, command_path);

    const version = std.mem.trim(u8, version_val.string, " \t\r\n");
    if (version.len == 0) return try resolvePackageManagerVersionFromCommand(allocator, node_install_dir, command_path);

    return @as(?[]u8, try allocator.dupe(u8, version));
}

fn resolvePackageManagerVersionFromCommand(allocator: std.mem.Allocator, node_install_dir: []const u8, command_path: []const u8) !?[]u8 {
    var env_map = try std.process.getEnvMap(allocator);
    defer env_map.deinit();

    const old_path = env_map.get("PATH") orelse "";
    const child_path = try std.fmt.allocPrint(allocator, "{s};{s}", .{ node_install_dir, old_path });
    defer allocator.free(child_path);
    try env_map.put("PATH", child_path);

    // Spawn .cmd/.bat as argv[0] so Zig uses scriptCommandLine quoting
    // (nvm-windows/nvm#1408 — see shared/cmd_spawn.zig).
    const version_args = [_][]const u8{"--version"};
    const argv = try cmd_spawn.buildEntrypointArgv(allocator, command_path, &version_args);
    defer allocator.free(argv);

    const result = std.process.Child.run(.{
        .allocator = allocator,
        .argv = argv,
        .env_map = &env_map,
    }) catch return null;
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.term != .Exited or result.term.Exited != 0) {
        return null;
    }

    var lines = std.mem.tokenizeAny(u8, result.stdout, "\r\n");
    const line = lines.next() orelse return null;
    const trimmed = std.mem.trim(u8, line, " \t\r\n");
    if (trimmed.len == 0) return null;

    return try allocator.dupe(u8, trimmed);
}

fn extractPackageNodeEngine(allocator: std.mem.Allocator, raw: []const u8) !?[]u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch return null;
    defer parsed.deinit();

    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return null,
    };

    // devEngines.runtime.version takes precedence over engines.node.
    if (obj.get("devEngines")) |dev_engines_val| {
        if (dev_engines_val == .object) {
            if (dev_engines_val.object.get("runtime")) |runtime_val| {
                if (runtime_val == .object) {
                    if (runtime_val.object.get("version")) |version_val| {
                        if (version_val == .string) {
                            return try allocator.dupe(u8, version_val.string);
                        }
                    }
                }
            }
        }
    }

    // Fall back to engines.node.
    if (obj.get("engines")) |engines_val| {
        if (engines_val == .object) {
            if (engines_val.object.get("node")) |node_val| {
                if (node_val == .string) {
                    return try allocator.dupe(u8, node_val.string);
                }
            }
        }
    }

    return null;
}

fn parsePackageManagerMismatchAction(raw: []const u8) PackageManagerMismatchAction {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(value, "ignore")) return .ignore;
    if (std.ascii.eqlIgnoreCase(value, "warn")) return .warn;
    return .@"error";
}

fn parseMinimumAgeMinutes(raw: []const u8) ?u64 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;

    return std.fmt.parseUnsigned(u64, trimmed, 10) catch |err| switch (err) {
        error.Overflow => std.math.maxInt(u64),
        else => null,
    };
}

fn executablePath(allocator: std.mem.Allocator, root: []const u8, version: []const u8) ![]u8 {
    const bare = if (version.len > 0 and (version[0] == 'v' or version[0] == 'V')) version[1..] else version;
    const version_dir = try std.fmt.allocPrint(allocator, "v{s}", .{bare});
    defer allocator.free(version_dir);

    return std.fs.path.join(allocator, &.{ root, version_dir, "node.exe" });
}

fn isInstalled(node_bin: []const u8) bool {
    std.fs.cwd().access(node_bin, .{}) catch return false;
    return true;
}

fn tryNodePathAtRoot(allocator: std.mem.Allocator, root: []const u8, version: []const u8) !?[]u8 {
    const node_bin = try executablePath(allocator, root, version);
    if (isInstalled(node_bin)) return node_bin;
    allocator.free(node_bin);
    return null;
}

fn execNvmCapture(allocator: std.mem.Allocator, nvm_args: []const []const u8) ![]u8 {
    if (nvmCaptureAlreadyActive(allocator)) return error.CommandFailed;
    simulateNvmCommandLookup(allocator);

    const nvm_exe = try resolveNvmExePath(allocator);
    defer allocator.free(nvm_exe);

    var argv = try allocator.alloc([]const u8, nvm_args.len + 1);
    defer allocator.free(argv);
    argv[0] = nvm_exe;
    for (nvm_args, 0..) |arg, i| {
        argv[i + 1] = arg;
    }

    var env_map = nvmCaptureEnvMap(allocator) catch return error.CommandFailed;
    defer env_map.deinit();

    const result = try std.process.Child.run(.{
        .allocator = allocator,
        .argv = argv,
        .env_map = &env_map,
    });
    defer allocator.free(result.stderr);

    if (result.term != .Exited or result.term.Exited != 0) {
        defer allocator.free(result.stdout);
        return error.CommandFailed;
    }

    return result.stdout;
}

fn simulateNvmCommandLookup(allocator: std.mem.Allocator) void {
    const command_hives = registry.commandLookupHives();
    const value = registry.queryStringWithFallback(allocator, command_hives, reg_nvm_cmd_path, "") catch return;
    allocator.free(value);
}

fn parseCsvList(allocator: std.mem.Allocator, raw: []const u8) ![]const []const u8 {
    var out = std.ArrayListUnmanaged([]const u8){};
    defer out.deinit(allocator);

    var it = std.mem.tokenizeScalar(u8, raw, ',');
    while (it.next()) |part| {
        const item = std.mem.trim(u8, part, " \t\r\n");
        if (item.len == 0) continue;
        const copy = try allocator.dupe(u8, item);
        try out.append(allocator, copy);
    }

    if (out.items.len == 0) {
        const fallback = try allocator.dupe(u8, ".nvmrc");
        try out.append(allocator, fallback);
    }

    return out.toOwnedSlice(allocator);
}

fn loadFirstConfiguredRegistryValue(allocator: std.mem.Allocator, pref_hives: []const windows.HKEY, value_name: []const u8) !?[]u8 {
    var buf: [8]RegistrySource = undefined;
    for (collectPolicyThenPrefSources(allocator, pref_hives, &buf)) |src| {
        if (try registry.queryMultiStringOptional(allocator, src.hive, src.path, value_name)) |configured| {
            defer freeStringList(allocator, configured);

            for (configured) |item| {
                const trimmed = std.mem.trim(u8, item, " \t\r\n");
                if (trimmed.len == 0) continue;
                return try allocator.dupe(u8, trimmed);
            }
        }

        const raw = registry.queryString(allocator, src.hive, src.path, value_name) catch continue;
        defer allocator.free(raw);

        var it = std.mem.tokenizeScalar(u8, raw, ',');
        while (it.next()) |part| {
            const trimmed = std.mem.trim(u8, part, " \t\r\n");
            if (trimmed.len == 0) continue;
            return try allocator.dupe(u8, trimmed);
        }
    }

    return null;
}

fn freeStringList(allocator: std.mem.Allocator, values: []const []const u8) void {
    for (values) |item| allocator.free(item);
    allocator.free(values);
}

fn expandEnv(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    var result = std.ArrayListUnmanaged(u8){};
    defer result.deinit(allocator);

    var i: usize = 0;
    while (i < path.len) {
        if (path[i] == '%') {
            const end = std.mem.indexOfScalarPos(u8, path, i + 1, '%') orelse {
                try result.append(allocator, path[i]);
                i += 1;
                continue;
            };
            const var_name = path[i + 1 .. end];
            const value = std.process.getEnvVarOwned(allocator, var_name) catch null;
            if (value) |env_value| {
                defer allocator.free(env_value);
                try result.appendSlice(allocator, env_value);
            } else {
                try result.append(allocator, '%');
                try result.appendSlice(allocator, var_name);
                try result.append(allocator, '%');
            }
            i = end + 1;
        } else {
            try result.append(allocator, path[i]);
            i += 1;
        }
    }

    return result.toOwnedSlice(allocator);
}

test "resolveUserAlias matches configured aliases case-insensitively" {
    const aliases = [_][]const u8{
        "stable=24.9.0",
        " nightly = 25.0.0 ",
        "broken",
        "empty=",
    };

    try std.testing.expectEqualStrings("24.9.0", resolveUserAlias(&aliases, "stable").?);
    try std.testing.expectEqualStrings("25.0.0", resolveUserAlias(&aliases, "NIGHTLY").?);
    try std.testing.expect(resolveUserAlias(&aliases, "missing") == null);
}

test "selectEffectiveVersion keeps requested version when no alias matches" {
    const aliases = [_][]const u8{
        "stable=24.9.0",
        "nightly=25.0.0",
    };

    try std.testing.expectEqualStrings("18.20.8", selectEffectiveVersion(&aliases, "18.20.8"));
}

test "parseMinimumAgeMinutes parses valid decimal strings" {
    try std.testing.expectEqual(@as(?u64, 1440), parseMinimumAgeMinutes("1440"));
    try std.testing.expectEqual(@as(?u64, 0), parseMinimumAgeMinutes("0"));
}

test "parseMinimumAgeMinutes saturates overflow and rejects invalid" {
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), parseMinimumAgeMinutes("10000000000000000000000000"));
    try std.testing.expect(parseMinimumAgeMinutes("not-a-number") == null);
    try std.testing.expect(parseMinimumAgeMinutes("   ") == null);
}

test "effectiveNpmModuleMinimumAge uses 2-day Certified default when unset" {
    try std.testing.expectEqual(@as(?u64, null), effectiveNpmModuleMinimumAge(null, false));
    try std.testing.expectEqual(@as(?u64, certified_npm_module_minimum_age_minutes), effectiveNpmModuleMinimumAge(null, true));
    try std.testing.expectEqual(@as(?u64, 0), effectiveNpmModuleMinimumAge(0, true));
    try std.testing.expectEqual(@as(?u64, 1440), effectiveNpmModuleMinimumAge(1440, true));
}

test "collectPolicyThenPrefSources without governance: preference hives only" {
    // No AccessToken in the test environment → AllowsMachinePolicy is false.
    const hives = [_]windows.HKEY{ windows.HKEY_LOCAL_MACHINE, windows.HKEY_CURRENT_USER };
    var buf: [8]RegistrySource = undefined;
    const sources = collectPolicyThenPrefSources(std.testing.allocator, &hives, &buf);
    try std.testing.expectEqual(@as(usize, 2), sources.len);
    try std.testing.expect(hiveIsLocalMachine(sources[0].hive));
    try std.testing.expectEqualStrings(reg_path, sources[0].path);
    try std.testing.expect(!hiveIsLocalMachine(sources[1].hive));
    try std.testing.expectEqualStrings(reg_path, sources[1].path);
}

test "collectPolicyThenPrefSources community without governance: HKCU pref only" {
    const hives = [_]windows.HKEY{windows.HKEY_CURRENT_USER};
    var buf: [8]RegistrySource = undefined;
    const sources = collectPolicyThenPrefSources(std.testing.allocator, &hives, &buf);
    try std.testing.expectEqual(@as(usize, 1), sources.len);
    try std.testing.expect(!hiveIsLocalMachine(sources[0].hive));
    try std.testing.expectEqualStrings(reg_path, sources[0].path);
}

test "tokenAllowsStructuredLogging accepts eligible license in grace window" {
    const token = "header.eyJsaWMiOiJjb21wbGlhbmNlIiwidG1wIjpmYWxzZSwibmJmIjoxMDAsImV4cCI6MjAwfQ.signature";
    try std.testing.expect(tokenAllowsStructuredLogging(std.testing.allocator, token, 201));
    try std.testing.expect(tokenAllowsStructuredLogging(std.testing.allocator, token, 200 + (7 * 24 * 60 * 60)));
}

test "tokenAllowsStructuredLogging accepts audit entitlement array" {
    const array_token = "header.eyJsaWMiOlsiYXVkaXQiLCJidWlsZCJdLCJ0bXAiOmZhbHNlLCJuYmYiOjEwMCwiZXhwIjoyMDB9.signature";
    const string_audit = "header.eyJsaWMiOiJhdWRpdCIsInRtcCI6ZmFsc2UsIm5iZiI6MTAwLCJleHAiOjIwMH0.signature";
    try std.testing.expect(tokenAllowsStructuredLogging(std.testing.allocator, array_token, 201));
    try std.testing.expect(tokenAllowsStructuredLogging(std.testing.allocator, string_audit, 201));
}

test "tokenAllowsStructuredLogging rejects ineligible or invalid tokens" {
    const professional = "header.eyJsaWMiOiJwcm9mZXNzaW9uYWwiLCJ0bXAiOmZhbHNlLCJleHAiOjIwMH0.signature";
    const temporary = "header.eyJsaWMiOiJjb21wbGlhbmNlIiwidG1wIjp0cnVlLCJleHAiOjIwMH0.signature";
    const expired = "header.eyJwbGFuIjoiZ292ZXJuYW5jZSIsInRtcCI6ZmFsc2UsImV4cCI6MjAwfQ.signature";
    const build_only = "header.eyJsaWMiOlsiYnVpbGQiXSwidG1wIjpmYWxzZSwiZXhwIjoyMDB9.signature";

    try std.testing.expect(!tokenAllowsStructuredLogging(std.testing.allocator, professional, 100));
    try std.testing.expect(!tokenAllowsStructuredLogging(std.testing.allocator, temporary, 100));
    try std.testing.expect(!tokenAllowsStructuredLogging(std.testing.allocator, expired, 201 + (7 * 24 * 60 * 60)));
    try std.testing.expect(!tokenAllowsStructuredLogging(std.testing.allocator, build_only, 100));
    try std.testing.expect(!tokenAllowsStructuredLogging(std.testing.allocator, "invalid", 100));
}

test "licenseVerifiedWithinMaxAge accepts fresh stamp and rejects stale" {
    const stamp = "2026-09-01T00:00:00Z";
    const stamp_unix: i64 = 1788220800; // 2026-09-01T00:00:00Z
    try std.testing.expect(licenseVerifiedWithinMaxAge(stamp, stamp_unix));
    try std.testing.expect(licenseVerifiedWithinMaxAge(stamp, stamp_unix + (30 * 24 * 60 * 60)));
    try std.testing.expect(!licenseVerifiedWithinMaxAge(stamp, stamp_unix + (30 * 24 * 60 * 60) + 1));
    try std.testing.expect(!licenseVerifiedWithinMaxAge("", stamp_unix));
    try std.testing.expect(!licenseVerifiedWithinMaxAge("not-a-date", stamp_unix));
}

fn testShimConfig(auto_install: bool) ShimConfig {
    return .{
        .root = "",
        .active_version = "",
        .auto_use = false,
        .auto_install = auto_install,
        .auto_install_prompt = false,
        .auto_detect = &.{},
        .aliases = &.{},
        .log_executions = false,
        .structured_logging = false,
        .enforce_permission_model = false,
        .enforce_permission_model_machine_policy = false,
        .permission_grant_audit = false,
        .freeze_v8_global_objects = false,
        .disable_eval_and_string_execution = false,
        .package_manager_mismatch_action = .ignore,
        .npm_module_minimum_age = null,
        .npm_module_minimum_age_machine_policy = false,
        .npm_registry_fallback = null,
        .block_package_manager_lifecycle_scripts = false,
    };
}

fn expectAutoInstallText(failure: errors.AutoInstallFailure, code: []const u8, needle: []const u8) !void {
    const allocator = std.testing.allocator;
    const text = try errors.formatAutoInstallFailure(allocator, failure);
    defer allocator.free(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "AutoInstallFailed") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, code) != null);
    try std.testing.expect(std.mem.indexOf(u8, text, needle) != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "Event code: ") != null);
}

test "auto-install messages name the failing step and NVM code" {
    try expectAutoInstallText(.{ .prompt_failed = "24.17.0" }, "NVM4307", "nvm install 24.17.0");
    try expectAutoInstallText(.nvm_exe_not_found, "NVM4308", "NVM_HOME");
    try expectAutoInstallText(.{ .spawn_failed = .{ .version = "24.17.0", .path = "C:\\Tools\\nvm.exe" } }, "NVM4309", "C:\\Tools\\nvm.exe");
    try expectAutoInstallText(.{ .install_failed = .{ .version = "24.17.0", .exit_code = 9 } }, "NVM4310", "code 9");
    try expectAutoInstallText(.{ .unresolved_after_install = "24.17.0" }, "NVM4311", "still not available");
}

test "disabled auto-install and an explicit version do not launch nvm" {
    const allocator = std.testing.allocator;
    var missing = ResolvedNode{
        .requested_version = "24.17.0",
        .effective_version = "24.17.0",
        .version_source = "test",
    };
    try std.testing.expectError(error.NodeNotFound, ensureInstalledNode(allocator, testShimConfig(false), null, &missing));

    var overridden = ResolvedNode{
        .requested_version = "24.17.0",
        .effective_version = "24.17.0",
        .version_source = "test",
    };
    try std.testing.expectError(error.NodeNotFound, ensureInstalledNode(allocator, testShimConfig(true), "24.17.0", &overridden));
}

test "nvm command runner reports a missing executable, a bad spawn, and the exit code" {
    const allocator = std.testing.allocator;

    const missing = try runNvmExecutable(allocator, "C:\\__nvm_auto_install_missing__\\nvm.exe", &.{});
    try std.testing.expect(missing == .exe_not_found);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(.{ .sub_path = "not-nvm.exe", .data = "not a program" });
    const dir = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(dir);
    const bad_exe = try std.fs.path.join(allocator, &.{ dir, "not-nvm.exe" });
    defer allocator.free(bad_exe);
    const spawned = try runNvmExecutable(allocator, bad_exe, &.{});
    switch (spawned) {
        .spawn_failed => |path| allocator.free(path),
        else => return error.TestUnexpectedResult,
    }

    const system_root = try std.process.getEnvVarOwned(allocator, "SystemRoot");
    defer allocator.free(system_root);
    const cmd = try std.fs.path.join(allocator, &.{ system_root, "System32", "cmd.exe" });
    defer allocator.free(cmd);

    const failed = try runNvmExecutable(allocator, cmd, &.{ "/c", "exit 9" });
    switch (failed) {
        .install_failed => |code| try std.testing.expectEqual(@as(u32, 9), code),
        else => return error.TestUnexpectedResult,
    }

    const ok = try runNvmExecutable(allocator, cmd, &.{ "/c", "exit 0" });
    try std.testing.expect(ok == .ok);
}

test "activation shim directories are never ProgramRoot" {
    try std.testing.expect(isActivationShimDirectory("C:\\Users\\me\\AppData\\Local\\Author Software\\nvm\\.shim"));
    try std.testing.expect(isActivationShimDirectory("C:\\Users\\me\\AppData\\Local\\Author Software\\nvm\\.nodejs"));
    try std.testing.expect(isActivationShimDirectory("C:\\nvm\\.shim\\"));
    try std.testing.expect(!isActivationShimDirectory("C:\\Users\\me\\AppData\\Local\\Author Software\\nvm"));
    try std.testing.expect(!isActivationShimDirectory("C:\\Users\\me\\AppData\\Local\\Author Software\\nvm\\utils"));
}

test "nvm.exe inside .shim is rejected as the CLI" {
    const allocator = std.testing.allocator;
    const blocked = try runNvmExecutable(allocator, "C:\\Users\\me\\AppData\\Local\\Author Software\\nvm\\.shim\\nvm.exe", &.{ "list", "releases" });
    try std.testing.expect(blocked == .exe_not_found);
}

test "canonicalPackageManagerName maps runner aliases to the package manager" {
    try std.testing.expectEqualStrings("npm", canonicalPackageManagerName("npx"));
    try std.testing.expectEqualStrings("npm", canonicalPackageManagerName("NPX"));
    try std.testing.expectEqualStrings("npm", canonicalPackageManagerName("npm"));
    try std.testing.expectEqualStrings("yarn", canonicalPackageManagerName("yarnpkg"));
    try std.testing.expectEqualStrings("pnpm", canonicalPackageManagerName("pnpx"));
    try std.testing.expectEqualStrings("pnpm", canonicalPackageManagerName("pnx"));
    try std.testing.expectEqualStrings("pnpm", canonicalPackageManagerName("pnpm"));
}

test "packageManagerNamesMatch treats npx as npm" {
    try std.testing.expect(packageManagerNamesMatch("npm", "npx"));
    try std.testing.expect(packageManagerNamesMatch("NPM", "npx"));
    try std.testing.expect(packageManagerNamesMatch("yarn", "yarnpkg"));
    try std.testing.expect(packageManagerNamesMatch("pnpm", "pnpx"));
    try std.testing.expect(!packageManagerNamesMatch("npm", "yarn"));
    try std.testing.expect(!packageManagerNamesMatch("npm", "pnpm"));
}
