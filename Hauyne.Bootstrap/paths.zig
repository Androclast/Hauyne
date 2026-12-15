// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// This Source Code Form is "Incompatible With Secondary Licenses", as defined by the
// Mozilla Public License, v. 2.0.

const std = @import("std");
const CharT = @import("types/common.zig").CharT;
const is_windows = @import("types/common.zig").is_windows;

pub fn toUtf16Comptime(comptime s: [:0]const u8) *const [s.len:0]u16 {
    const buf: [s.len:0]u16 = comptime blk: {
        var b: [s.len:0]u16 = undefined;
        for (s, 0..) |c, i| b[i] = c;
        break :blk b;
    };
    return &buf;
}

pub fn litCharT(comptime s: [:0]const u8) [*:0]const CharT {
    if (is_windows) return toUtf16Comptime(s);
    return s.ptr;
}

pub fn appendLog(log_path: []const u8, msg: []const u8) void {
    if (is_windows) {
        const CC = std.builtin.CallingConvention.c;
        const HANDLE = std.os.windows.HANDLE;
        const INVALID_HANDLE_VALUE = std.os.windows.INVALID_HANDLE_VALUE;
        const FILE_SHARE_READ: u32 = 0x00000001;
        const FILE_SHARE_WRITE: u32 = 0x00000002;
        const CreateFileW = @extern(*const fn ([*:0]const u16, u32, u32, ?*anyopaque, u32, u32, ?*anyopaque) callconv(CC) HANDLE, .{ .name = "CreateFileW", .library_name = "kernel32" });
        const WriteFile = @extern(*const fn (HANDLE, [*]const u8, u32, ?*u32, ?*anyopaque) callconv(CC) i32, .{ .name = "WriteFile", .library_name = "kernel32" });
        const SetFilePointer = @extern(*const fn (HANDLE, i32, ?*i32, u32) callconv(CC) u32, .{ .name = "SetFilePointer", .library_name = "kernel32" });
        const CloseHandle = @extern(*const fn (HANDLE) callconv(CC) i32, .{ .name = "CloseHandle", .library_name = "kernel32" });

        var path_w: [512]u16 = undefined;
        if (log_path.len >= path_w.len) return;
        for (log_path, 0..) |c, i| path_w[i] = c;
        path_w[log_path.len] = 0;
        const h = CreateFileW(@ptrCast(&path_w), 0x40000000, FILE_SHARE_READ | FILE_SHARE_WRITE, null, 4, 0x80, null);
        if (h == INVALID_HANDLE_VALUE) return;
        defer _ = CloseHandle(h);
        _ = SetFilePointer(h, 0, null, 2);
        var written: u32 = 0;
        _ = WriteFile(h, msg.ptr, @intCast(msg.len), &written, null);
        _ = WriteFile(h, "\n".ptr, 1, &written, null);
    } else {
        const fd = std.posix.openat(std.posix.AT.FDCWD, log_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644) catch return;
        defer _ = std.c.close(fd);
        _ = std.c.write(fd, msg.ptr, msg.len);
        _ = std.c.write(fd, "\n".ptr, 1);
    }
}

pub fn charTLen(ptr: [*:0]const CharT) usize {
    var len: usize = 0;
    while (ptr[len] != 0) : (len += 1) {}
    return len;
}

pub fn parentDirCharT(path: []const CharT) ?[]const CharT {
    const fwd = std.mem.lastIndexOfScalar(CharT, path, '/');
    if (is_windows) {
        const back = std.mem.lastIndexOfScalar(CharT, path, '\\');
        const best = if (back) |bv| (if (fwd) |fv| @max(bv, fv) else bv) else fwd;
        return if (best) |idx| path[0..idx] else null;
    }
    return if (fwd) |idx| path[0..idx] else null;
}

pub fn endsWithCharT(haystack: []const CharT, comptime suffix: []const u8) bool {
    if (haystack.len < suffix.len) return false;
    const tail = haystack[haystack.len - suffix.len ..];
    inline for (suffix, 0..) |c, i| if (tail[i] != c) return false;
    return true;
}

pub fn copyToBufferCharT(buf: []CharT, src: []const CharT) ?[*:0]const CharT {
    if (src.len >= buf.len) return null;
    @memcpy(buf[0..src.len], src);
    buf[src.len] = 0;
    return @ptrCast(buf[0..src.len :0].ptr);
}

pub fn appendAsciiCharT(buf: []CharT, pos: usize, comptime suffix: []const u8) ?[*:0]const CharT {
    if (pos + suffix.len >= buf.len) return null;
    inline for (suffix, 0..) |c, i| buf[pos + i] = c;
    buf[pos + suffix.len] = 0;
    return @ptrCast(buf[0 .. pos + suffix.len :0].ptr);
}

pub fn joinAsciiCharT(buf: []CharT, parent: []const CharT, sep: CharT, comptime name: []const u8) ?[*:0]const CharT {
    if (parent.len + 1 + name.len >= buf.len) return null;
    @memcpy(buf[0..parent.len], parent);
    buf[parent.len] = sep;
    return appendAsciiCharT(buf, parent.len + 1, name);
}

pub fn charTtoUtf8(src: []const CharT, out: []u8) []const u8 {
    if (!is_windows) {
        const len = @min(src.len, out.len);
        @memcpy(out[0..len], src[0..len]);
        return out[0..len];
    }
    const n = std.unicode.utf16LeToUtf8(out, src) catch return out[0..0];
    return out[0..n];
}

pub fn buildLogPath(buf: []u8, parent: []const CharT) []const u8 {
    const suffix = "/hauyne.log";
    if (buf.len <= suffix.len) return "hauyne.log";
    const base = charTtoUtf8(parent, buf[0 .. buf.len - suffix.len]);
    @memcpy(buf[base.len..][0..suffix.len], suffix);
    return buf[0 .. base.len + suffix.len];
}
