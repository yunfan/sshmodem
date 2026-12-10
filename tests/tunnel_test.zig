//! 隧道引擎端到端（纯内存，无 fd）。两个 Tunnel 用字节泵对接，
//! 覆盖：握手、开流/接受/拒绝、双向数据、半关闭、流控背压、注入重同步。

const std = @import("std");
const smodem = @import("smodem");
const Tunnel = smodem.Tunnel;
const Event = smodem.Event;

const alloc = std.testing.allocator;

/// 在两端之间来回搬字节，直到没有更多可搬。
fn pump(a: *Tunnel, b: *Tunnel) !void {
    var buf: [8192]u8 = undefined;
    var progress = true;
    while (progress) {
        progress = false;
        const na = a.send(&buf);
        if (na > 0) {
            try b.recv(buf[0..na]);
            progress = true;
        }
        const nb = b.send(&buf);
        if (nb > 0) {
            try a.recv(buf[0..nb]);
            progress = true;
        }
    }
}

/// 泵中途注入垃圾（模拟堡垒机倒计时），验证重同步。
fn pumpWithInjection(a: *Tunnel, b: *Tunnel, junk: []const u8) !void {
    var buf: [8192]u8 = undefined;
    var progress = true;
    var injected = false;
    while (progress) {
        progress = false;
        const na = a.send(&buf);
        if (na > 0) {
            if (!injected and na > 4) {
                // 把 junk 插到 a→b 数据流中间
                try b.recv(buf[0 .. na / 2]);
                try b.recv(junk);
                try b.recv(buf[na / 2 .. na]);
                injected = true;
            } else {
                try b.recv(buf[0..na]);
            }
            progress = true;
        }
        const nb = b.send(&buf);
        if (nb > 0) {
            try a.recv(buf[0..nb]);
            progress = true;
        }
    }
}

const Collected = struct {
    ready: bool = false,
    opens: std.ArrayList(struct { id: u32, meta: []u8 }) = .empty,
    accepts: std.ArrayList(u32) = .empty,
    rejects: std.ArrayList(struct { id: u32, code: u8 }) = .empty,
    data: std.ArrayList(struct { id: u32, bytes: []u8 }) = .empty,
    writable: std.ArrayList(u32) = .empty,
    eofs: std.ArrayList(u32) = .empty,
    resets: std.ArrayList(u32) = .empty,

    fn deinit(self: *Collected) void {
        for (self.opens.items) |o| alloc.free(o.meta);
        for (self.data.items) |d| alloc.free(d.bytes);
        self.opens.deinit(alloc);
        self.accepts.deinit(alloc);
        self.rejects.deinit(alloc);
        self.data.deinit(alloc);
        self.writable.deinit(alloc);
        self.eofs.deinit(alloc);
        self.resets.deinit(alloc);
    }

    fn drain(self: *Collected, t: *Tunnel) !void {
        while (t.nextEvent()) |ev| switch (ev) {
            .ready => self.ready = true,
            .stream_open => |x| try self.opens.append(alloc, .{ .id = x.id, .meta = try alloc.dupe(u8, x.metadata) }),
            .stream_accept => |x| try self.accepts.append(alloc, x.id),
            .stream_reject => |x| try self.rejects.append(alloc, .{ .id = x.id, .code = x.code }),
            .stream_data => |x| try self.data.append(alloc, .{ .id = x.id, .bytes = try alloc.dupe(u8, x.bytes) }),
            .stream_writable => |id| try self.writable.append(alloc, id),
            .stream_eof => |id| try self.eofs.append(alloc, id),
            .stream_reset => |x| try self.resets.append(alloc, x.id),
            .datagram_open, .datagram_accept, .datagram_reject, .datagram => {},
            .log => {},
            .closed => {},
        };
    }

    fn dataFor(self: *Collected, id: u32, out: *std.ArrayList(u8)) !void {
        for (self.data.items) |d| if (d.id == id) try out.appendSlice(alloc, d.bytes);
    }
};

fn runHandshakeAndEcho(enc: smodem.tunnel.Encoding) !void {
    const cfg = smodem.tunnel.Config{ .encoding = enc };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();

    try pump(&client, &server);

    var cc = Collected{};
    defer cc.deinit();
    var sc = Collected{};
    defer sc.deinit();
    try cc.drain(&client);
    try sc.drain(&server);
    try std.testing.expect(cc.ready);
    try std.testing.expect(sc.ready);
    try std.testing.expect(client.isReady());
    try std.testing.expect(server.isReady());

    // client 开流，元数据不透明（这里放一段假地址块）。
    const meta = "\x03\x0bexample.com\x01\xbb";
    const id = try client.open(meta);
    try std.testing.expectEqual(@as(u32, 1), id); // client 用奇数
    try pump(&client, &server);

    sc.deinit();
    sc = Collected{};
    try sc.drain(&server);
    try std.testing.expectEqual(@as(usize, 1), sc.opens.items.len);
    try std.testing.expectEqual(id, sc.opens.items[0].id);
    try std.testing.expectEqualSlices(u8, meta, sc.opens.items[0].meta);

    // server 接受，回一段绑定地址。
    try server.accept(id, "\x01\x00\x00\x00\x00\x00\x00");
    try pump(&client, &server);
    cc.deinit();
    cc = Collected{};
    try cc.drain(&client);
    try std.testing.expectEqual(@as(usize, 1), cc.accepts.items.len);

    // 双向数据。
    _ = try client.write(id, "ping");
    try pump(&client, &server);
    sc.deinit();
    sc = Collected{};
    try sc.drain(&server);
    {
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(alloc);
        try sc.dataFor(id, &got);
        try std.testing.expectEqualStrings("ping", got.items);
    }
    try server.consume(id, 4);

    _ = try server.write(id, "pong!");
    try pump(&client, &server);
    cc.deinit();
    cc = Collected{};
    try cc.drain(&client);
    {
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(alloc);
        try cc.dataFor(id, &got);
        try std.testing.expectEqualStrings("pong!", got.items);
    }
    try client.consume(id, 5);

    // 半关闭：client 先关写。
    try client.closeWrite(id);
    try pump(&client, &server);
    sc.deinit();
    sc = Collected{};
    try sc.drain(&server);
    try std.testing.expectEqual(@as(usize, 1), sc.eofs.items.len);

    // server 关写 → 双向关闭。
    try server.closeWrite(id);
    try pump(&client, &server);
    cc.deinit();
    cc = Collected{};
    try cc.drain(&client);
    try std.testing.expectEqual(@as(usize, 1), cc.eofs.items.len);
}

test "handshake + echo over b64" {
    try runHandshakeAndEcho(.b64);
}
test "handshake + echo over esc" {
    try runHandshakeAndEcho(.esc);
}
test "handshake + echo over raw" {
    try runHandshakeAndEcho(.raw);
}
test "handshake + echo over b32" {
    try runHandshakeAndEcho(.b32);
}

test "open rejected maps through" {
    const cfg = smodem.tunnel.Config{};
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    _ = client.nextEvent();
    while (client.nextEvent()) |_| {}
    while (server.nextEvent()) |_| {}

    const id = try client.open("\x01\x7f\x00\x00\x01\x00\x50");
    try pump(&client, &server);
    // server 侧取出 open，拒绝，错误码 0x05（连接被拒）。
    var sc = Collected{};
    defer sc.deinit();
    try sc.drain(&server);
    try std.testing.expectEqual(@as(usize, 1), sc.opens.items.len);
    try server.reject(id, 0x05);
    try pump(&client, &server);

    var cc = Collected{};
    defer cc.deinit();
    try cc.drain(&client);
    try std.testing.expectEqual(@as(usize, 1), cc.rejects.items.len);
    try std.testing.expectEqual(@as(u8, 0x05), cc.rejects.items[0].code);
}

test "packet MTU bounds encoded TCP DATA and sends a single byte immediately" {
    try std.testing.expectError(error.InvalidMtu, Tunnel.init(alloc, .{ .mtu = smodem.tunnel.min_mtu - 1 }, .client));
    const data = [_]u8{0} ** 3001; // ESC 每个载荷字节都必须转义
    for ([_]Encoding{ .raw, .esc, .b64, .b32 }) |enc| {
        for ([_]u16{ smodem.tunnel.min_mtu, 1280, 1500 }) |mtu| {
            const cfg = smodem.tunnel.Config{ .encoding = enc, .mtu = mtu };
            var client = try Tunnel.init(alloc, cfg, .client);
            defer client.deinit();
            var server = try Tunnel.init(alloc, cfg, .server);
            defer server.deinit();
            try pump(&client, &server);
            const id = try client.open("meta");
            try pump(&client, &server);
            try server.accept(id, "");
            try pump(&client, &server);
            drainAll(&server);

            // 首字节单独写入，后续大块由调用方按 write 返回值推进。
            var off: usize = 0;
            while (off < data.len) {
                const input = if (off == 0) data[0..1] else data[off..];
                const accepted = try client.write(id, input);
                try std.testing.expect(accepted > 0);
                const wire_len = client.pendingTx();
                try std.testing.expect(wire_len > 0 and wire_len <= mtu);
                var wire: [1500]u8 = undefined;
                try std.testing.expectEqual(wire_len, client.send(&wire));
                try server.recv(wire[0..wire_len]);
                const ev = server.nextEvent() orelse return error.TestUnexpectedResult;
                try std.testing.expect(ev == .stream_data);
                try std.testing.expectEqualSlices(u8, input[0..accepted], ev.stream_data.bytes);
                try std.testing.expect(server.nextEvent() == null);
                off += accepted;
            }
        }
    }
}

test "flow control caps write to window" {
    // 极小窗口：单流窗口 8 字节。
    const cfg = smodem.tunnel.Config{ .stream_window = 8, .session_window = 64 };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    while (client.nextEvent()) |_| {}
    while (server.nextEvent()) |_| {}

    const id = try client.open("meta");
    try pump(&client, &server);
    while (server.nextEvent()) |ev| if (ev == .stream_open) {
        try server.accept(ev.stream_open.id, "");
    };
    try pump(&client, &server);
    while (client.nextEvent()) |_| {}

    // 想写 20 字节，但窗口只有 8。
    const n1 = try client.write(id, "0123456789abcdefghij");
    try std.testing.expectEqual(@as(usize, 8), n1);
    // 窗口耗尽，再写返回 0。
    const n2 = try client.write(id, "xxxx");
    try std.testing.expectEqual(@as(usize, 0), n2);

    try pump(&client, &server);
    // server 收下 8 字节并消费 → 回补窗口。
    var sc = Collected{};
    defer sc.deinit();
    try sc.drain(&server);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(alloc);
    try sc.dataFor(id, &got);
    try std.testing.expectEqual(@as(usize, 8), got.items.len);
    try server.consume(id, 8);
    try pump(&client, &server);

    // client 收到 window 回补 → 可继续写。
    while (client.nextEvent()) |_| {}
    const n3 = try client.write(id, "yyyy");
    try std.testing.expect(n3 > 0);
}

test "mid-stream garbage injection triggers resync, data still delivered" {
    const cfg = smodem.tunnel.Config{ .encoding = .b64 };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    while (client.nextEvent()) |_| {}
    while (server.nextEvent()) |_| {}

    const id = try client.open("meta");
    try pump(&client, &server);
    while (server.nextEvent()) |ev| if (ev == .stream_open) try server.accept(ev.stream_open.id, "");
    try pump(&client, &server);
    while (client.nextEvent()) |_| {}

    // 先发一帧数据；注入垃圾会污染它（可能丢），但后续帧必须能重同步收到。
    _ = try client.write(id, "AAAA");
    try pumpWithInjection(&client, &server, "\r\n[session expires in 5 min]\r\n");
    while (server.nextEvent()) |_| {}

    // 注入之后，新数据必须完好送达。
    _ = try client.write(id, "BBBBBBBB");
    try pump(&client, &server);
    var sc = Collected{};
    defer sc.deinit();
    try sc.drain(&server);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(alloc);
    try sc.dataFor(id, &got);
    try std.testing.expect(std.mem.indexOf(u8, got.items, "BBBBBBBB") != null);
}

// ===================== 探针自动降档（M3） =====================

const Encoding = smodem.tunnel.Encoding;

const Mangler = *const fn ([]const u8, *std.ArrayList(u8)) anyerror!void;

fn mIdentity(in: []const u8, out: *std.ArrayList(u8)) !void {
    try out.appendSlice(alloc, in);
}
fn mOnlcr(in: []const u8, out: *std.ArrayList(u8)) !void { // 0x0A -> 0x0D 0x0A（插字节）
    for (in) |b| {
        if (b == 0x0A) try out.append(alloc, 0x0D);
        try out.append(alloc, b);
    }
}
fn mIstrip(in: []const u8, out: *std.ArrayList(u8)) !void { // 剥高位
    for (in) |b| try out.append(alloc, b & 0x7F);
}
fn mIsig(in: []const u8, out: *std.ArrayList(u8)) !void { // 吞 ^C ^Z ^\
    for (in) |b| {
        if (b == 0x03 or b == 0x1A or b == 0x1C) continue;
        try out.append(alloc, b);
    }
}

fn manglePump(a: *Tunnel, b: *Tunnel, ab: Mangler, ba: Mangler) !void {
    var buf: [8192]u8 = undefined;
    var tmp: std.ArrayList(u8) = .empty;
    defer tmp.deinit(alloc);
    var progress = true;
    var guard: usize = 0;
    while (progress and guard < 10000) : (guard += 1) {
        progress = false;
        const na = a.send(&buf);
        if (na > 0) {
            tmp.clearRetainingCapacity();
            try ab(buf[0..na], &tmp);
            try b.recv(tmp.items);
            progress = true;
        }
        const nb = b.send(&buf);
        if (nb > 0) {
            tmp.clearRetainingCapacity();
            try ba(buf[0..nb], &tmp);
            try a.recv(tmp.items);
            progress = true;
        }
    }
}

fn drainAll(t: *Tunnel) void {
    while (t.nextEvent()) |_| {}
}

/// 建立一对 auto_probe 隧道，用给定 mangler 跑到 ready，再校验一次数据往返。
fn probeAndVerify(ab: Mangler, ba: Mangler, want_client_tx: Encoding, want_server_tx: Encoding) !void {
    const cfg = smodem.tunnel.Config{ .auto_probe = true };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();

    try manglePump(&client, &server, ab, ba);
    try std.testing.expect(client.isReady());
    try std.testing.expect(server.isReady());
    // client 的 tx 方向 = client→server = ab；server 的 tx = server→client = ba。
    try std.testing.expectEqual(want_client_tx, client.txEncoding());
    try std.testing.expectEqual(want_server_tx, server.txEncoding());
    // 两端的 rx 应等于对端的 tx。
    try std.testing.expectEqual(want_server_tx, client.rxEncoding());
    try std.testing.expectEqual(want_client_tx, server.rxEncoding());
    drainAll(&client);
    drainAll(&server);

    // 真实数据必须在协商出的编码下穿过 mangler 完好送达。
    const id = try client.open("meta");
    try manglePump(&client, &server, ab, ba);
    while (server.nextEvent()) |ev| if (ev == .stream_open) try server.accept(ev.stream_open.id, "");
    try manglePump(&client, &server, ab, ba);
    drainAll(&client);
    const payload = "the quick brown fox 0123456789 \n\r\x03\x1a\xff\x00 done";
    _ = try client.write(id, payload);
    try manglePump(&client, &server, ab, ba);
    var sc = Collected{};
    defer sc.deinit();
    try sc.drain(&server);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(alloc);
    try sc.dataFor(id, &got);
    try std.testing.expectEqualSlices(u8, payload, got.items);
}

test "probe: clean pipe picks RAW both directions" {
    try probeAndVerify(mIdentity, mIdentity, .raw, .raw);
}

test "probe: ONLCR on client->server downgrades that direction to ESC" {
    try probeAndVerify(mOnlcr, mIdentity, .esc, .raw);
}

test "probe: ISTRIP on client->server downgrades to B64, other stays RAW" {
    try probeAndVerify(mIstrip, mIdentity, .b64, .raw);
}

test "probe: ISIG (byte-eating) downgrades to ESC" {
    try probeAndVerify(mIsig, mIdentity, .esc, .raw);
}

test "probe: both directions hostile (istrip) both pick B64" {
    try probeAndVerify(mIstrip, mIstrip, .b64, .b64);
}

// ===================== UDP 关联（M8） =====================

test "udp associate: open, accept, bidirectional datagrams" {
    const cfg = smodem.tunnel.Config{};
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    drainAll(&client);
    drainAll(&server);

    // client 开 UDP 关联（元数据 = 请求绑定地址，不透明）。
    const id = try client.openDatagram("\x01\x00\x00\x00\x00\x00\x00");
    try pump(&client, &server);

    // server 收到 datagram_open → accept。
    var got_open = false;
    while (server.nextEvent()) |ev| switch (ev) {
        .datagram_open => |x| {
            got_open = true;
            try std.testing.expectEqual(id, x.id);
            try server.acceptDatagram(x.id, "\x01\x00\x00\x00\x00\x00\x00");
        },
        else => {},
    };
    try std.testing.expect(got_open);
    try pump(&client, &server);

    var got_accept = false;
    while (client.nextEvent()) |ev| if (ev == .datagram_accept) {
        got_accept = true;
    };
    try std.testing.expect(got_accept);

    // client → server 数据报（载荷 = 目标地址块 + 数据，隧道不解释）。
    const dg1 = "\x01\x08\x08\x08\x08\x00\x35hello-dns-query";
    try std.testing.expect(try client.sendDatagram(id, dg1));
    try pump(&client, &server);
    var got_dg = false;
    while (server.nextEvent()) |ev| if (ev == .datagram) {
        got_dg = true;
        try std.testing.expectEqualSlices(u8, dg1, ev.datagram.payload);
    };
    try std.testing.expect(got_dg);

    // server → client 数据报（源地址块 + 数据）。
    const dg2 = "\x01\x08\x08\x08\x08\x00\x35response-payload";
    try std.testing.expect(try server.sendDatagram(id, dg2));
    try pump(&client, &server);
    var got_back = false;
    while (client.nextEvent()) |ev| if (ev == .datagram) {
        got_back = true;
        try std.testing.expectEqualSlices(u8, dg2, ev.datagram.payload);
    };
    try std.testing.expect(got_back);

    // client 结束关联 → server 收到 reset → 关联清除。
    try client.reset(id, 0);
    try pump(&client, &server);
    var got_reset = false;
    while (server.nextEvent()) |ev| if (ev == .stream_reset) {
        got_reset = true;
    };
    try std.testing.expect(got_reset);
}

test "udp associate: rejection propagates" {
    const cfg = smodem.tunnel.Config{};
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    drainAll(&client);
    drainAll(&server);

    _ = try client.openDatagram("meta");
    try pump(&client, &server);
    while (server.nextEvent()) |ev| if (ev == .datagram_open) {
        try server.rejectDatagram(ev.datagram_open.id, 0x01);
    };
    try pump(&client, &server);
    var got_reject = false;
    while (client.nextEvent()) |ev| if (ev == .datagram_reject) {
        got_reject = true;
        try std.testing.expectEqual(@as(u8, 0x01), ev.datagram_reject.code);
    };
    try std.testing.expect(got_reject);
}

// ===================== 保活 / 空闲超时 =====================

test "keepalive keeps an idle tunnel alive past idle timeout" {
    const cfg = smodem.tunnel.Config{ .keepalive_ms = 100, .idle_timeout_ms = 300 };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    try std.testing.expect(client.isReady() and server.isReady());
    drainAll(&client);
    drainAll(&server);

    // 空转远超 idle_timeout（300ms），期间只有保活 PING/PONG。不得超时。
    var t: u64 = 0;
    while (t <= 1000) : (t += 50) {
        try client.tick(t); // 无 fix 时此处会在 t>=300 抛 IdleTimeout
        try server.tick(t);
        try pump(&client, &server);
        drainAll(&client);
        drainAll(&server);
    }
    try std.testing.expect(client.isReady() and server.isReady());
}

test "idle timeout fires when peer truly silent" {
    const cfg = smodem.tunnel.Config{ .keepalive_ms = 100_000, .idle_timeout_ms = 300 };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    drainAll(&client);
    drainAll(&server);
    // 不 pump（对端完全沉默），keepalive 也关到很大 → 到点必须超时。
    try client.tick(100);
    try std.testing.expectError(error.IdleTimeout, client.tick(500));
}

// ===================== 会话窗口不泄漏（协议 §7.4）=====================

/// 开一条 client→server 流并让 server 接受，返回流 id。
fn openAccepted(client: *Tunnel, server: *Tunnel) !u32 {
    const id = try client.open("m");
    try pump(client, server);
    while (server.nextEvent()) |ev| if (ev == .stream_open) try server.accept(ev.stream_open.id, "");
    try pump(client, server);
    drainAll(client);
    return id;
}

fn expectFrame(wire: []const u8, kind: smodem.codec.frame.Type, id: u32, payload: []const u8) !void {
    const parsed = switch (smodem.codec.frame.parse(wire)) {
        .ok => |p| p,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(wire.len, parsed.consumed);
    try std.testing.expectEqual(kind, parsed.header.type);
    try std.testing.expectEqual(id, parsed.header.stream_id);
    try std.testing.expectEqualSlices(u8, payload, parsed.payload);
}

test "round robin sends one whole frame per ready stream and preserves close order" {
    const cfg = smodem.tunnel.Config{ .encoding = .raw };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    const a = try openAccepted(&client, &server);
    const b = try openAccepted(&client, &server);
    try server.closeWrite(a);
    try pump(&client, &server);

    for ([_][]const u8{ "a1", "a2", "a3" }) |bytes|
        try std.testing.expectEqual(bytes.len, try client.write(a, bytes));
    try client.closeWrite(a); // 两端都已半关闭，还有三帧数据等待出口。
    var wire: [100]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 3), client.send(wire[0..3]));
    try std.testing.expectEqual(@as(usize, 2), try client.write(b, "b1"));
    try std.testing.expectEqual(@as(usize, 2), try client.write(b, "b2"));
    const new = try client.open("late");
    // OPEN 到达时 A1 已部分写出，先补完 A1，随后 OPEN 优先。
    const tail = client.send(wire[3..]);
    try expectFrame(wire[0 .. 3 + tail], .data, a, "a1");
    try expectFrame(wire[0..client.send(&wire)], .open, new, "late");
    try expectFrame(wire[0..client.send(&wire)], .data, b, "b1");
    try expectFrame(wire[0..client.send(&wire)], .data, a, "a2");
    try expectFrame(wire[0..client.send(&wire)], .data, b, "b2");
    try expectFrame(wire[0..client.send(&wire)], .data, a, "a3");
    try expectFrame(wire[0..client.send(&wire)], .close, a, "");
    try std.testing.expectEqual(@as(usize, 0), client.pendingTx());
}

test "round robin teardown frees a partly sent retired flow and a queued live flow" {
    const cfg = smodem.tunnel.Config{ .encoding = .b64 };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    const a = try openAccepted(&client, &server);
    const b = try openAccepted(&client, &server);
    _ = try client.write(a, "pending");
    _ = try client.write(b, "live");
    var first: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), client.send(&first));
    try client.reset(a, 0);
    try std.testing.expect(client.pendingTx() > 0);
    // 此刻传输断开，testing.allocator 在退出时检查两个队列都被释放。
}

/// 反复"server 塞满流窗口 → client 不消费就 RESET"（= 浏览器中途取消下载）。
/// 会话窗口只够两轮；不归还额度的话第三轮起 write 恒为 0，隧道静默卡死。
fn abortedStreamsKeepSessionWindow(reset_before_delivery: bool) !void {
    const cfg = smodem.tunnel.Config{ .stream_window = 8, .session_window = 16 };
    var client = try Tunnel.init(alloc, cfg, .client);
    defer client.deinit();
    var server = try Tunnel.init(alloc, cfg, .server);
    defer server.deinit();
    try pump(&client, &server);
    drainAll(&client);
    drainAll(&server);

    for (0..10) |_| {
        const id = try openAccepted(&client, &server);
        try std.testing.expectEqual(@as(usize, 8), try server.write(id, "01234567"));
        // false：client 已收到数据但没 consume 就关；true：RESET 时数据还在路上。
        if (!reset_before_delivery) try pump(&client, &server);
        try client.reset(id, 0);
        try pump(&client, &server);
        drainAll(&client);
        drainAll(&server);
    }
}

test "reset with unconsumed data returns session window" {
    try abortedStreamsKeepSessionWindow(false);
}

test "data arriving after reset returns session window" {
    try abortedStreamsKeepSessionWindow(true);
}
