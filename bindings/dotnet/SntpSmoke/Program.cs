using OpenIec61850;

if (args.Length != 1) throw new ArgumentException("native-library");
Runtime.Load(args[0]);
void Require(bool condition, string message) { if (!condition) throw new Exception(message); }
byte[]? sent = null;
int dropped = 0;
var callbacks = new SntpCallbacks(capacity => {
    if (sent is null) return null;
    var request = sent; sent = null;
    var reply = new byte[48]; reply[0] = (byte)((request[0] & 0x38) | 4); reply[1] = 2;
    "TEST"u8.CopyTo(reply.AsSpan(12));
    request.AsSpan(40, 8).CopyTo(reply.AsSpan(24));
    request.AsSpan(40, 8).CopyTo(reply.AsSpan(32));
    request.AsSpan(40, 8).CopyTo(reply.AsSpan(40));
    return reply;
}, packet => { sent = packet; return true; }, () => 0, () => 0xe0000000UL << 32,
    Destroy: () => dropped++);
var client = new SntpClient(callbacks);
Require(client.Begin(1000).Status == 0, "Begin");
Require(client.Poll(1000).Event == 2, "Send");
var sample = client.Poll(1000);
Require(sample.Event == 6 && sample.Sample?.Stratum == 2, "Sample");
Require(sample.Sample!.ReferenceId.SequenceEqual("TEST"u8.ToArray()), "Reference ID");
Require(sample.Sample.OffsetQ32 == 0, "Offset");
Require(client.StartSchedule(15000, 1000).Running, "Start schedule");
Require(client.Begin(1000).Error == 2, "Reject mixed manual mode");
var waiting = client.PollSchedule();
Require(waiting.Action == 1 && waiting.NextDueMilliseconds >= 15000, "Preserve cooldown");
Require(!client.StopSchedule().Running, "Stop schedule");
client.Dispose(); client.Dispose();
Require(dropped == 1, "Exactly one driver release");
try { client.Poll(1000); throw new Exception("Disposed client accepted"); }
catch (ObjectDisposedException) { }
try { using var invalid = SntpClient.WithProtocolVersion(2, callbacks); throw new Exception("Invalid version accepted"); }
catch (ArgumentOutOfRangeException) { }
Require(dropped == 1, "Invalid version retained ownership");
using (var legacy = SntpClient.WithProtocolVersion(3, callbacks)) {
    Require(legacy.Begin(1000).Status == 0, "Version 3 begin");
    Require(legacy.Poll(1000).Event == 2 && sent![0] == 0x1b, "Version 3 send");
    Require(legacy.Poll(1000).Event == 6, "Version 3 sample");
    Require(legacy.StartSchedule(15000, 1000).Running, "Version 3 schedule");
    Require(legacy.PollSchedule().Action == 1, "Version 3 preserved cooldown");
}
Require(dropped == 2, "Version 3 release once");
var sources = new[] { new SntpSource(callbacks, 3), new SntpSource(callbacks, 4) };
try { using var invalidPool = new SntpPool(sources, 3, 1000, 1UL << 32); throw new Exception("Invalid quorum accepted"); }
catch (IecException) { }
Require(dropped == 2, "Rejected pool retains all source ownership");
using (var pool = new SntpPool(sources, 2, 1000, 1UL << 32)) {
    Require(pool.Start(1000).Running, "Start pool");
    for (nuint i = 0; i < 2; i++) {
        Require(pool.Poll(1000).Source == i, "Admit pool source");
        Require(pool.Poll(1000).Query.Event == 2 && sent![0] == (i == 0 ? 0x1b : 0x23), "Mixed pool versions");
        Require(pool.Poll(1000).Query.Event == 6, "Pool measurement");
    }
    var selected = pool.Poll(1000);
    Require(selected.Action == 4 && selected.SelectionError == 0 && selected.Agreeing == 2 && selected.Source == 0, "Pool selection");
    Require(selected.Query.Sample!.ReferenceId.SequenceEqual("TEST"u8.ToArray()), "Pool copied measurement");
    var idle = pool.Poll(1000);
    Require(idle.Query.Status == 6 && idle.Query.Error == 3 && !idle.Running && idle.Source is null,
        "Idle pool reports no active round");
    var rejected = pool.Start(0);
    Require(rejected.Query.Error == 7 && !rejected.Running && rejected.Source is null,
        "Expired restart does not admit a round");
    Require(selected.Query.Sample!.ReferenceId.SequenceEqual("TEST"u8.ToArray()), "Idle poll preserves selection");
    Require(selected.Query.NextAllowedMilliseconds == 15000, "Selected source admission metadata");
    pool.Start(1000);
    Require(pool.Poll(1000).Query.Error == 5 && pool.Poll(1000).Query.Error == 5, "Pool retained cooldown");
    Require(pool.Poll(1000).SelectionError == 2, "No stale pool selection");
}
Require(dropped == 4, "Pool releases all source ownership once");
SntpPool? callbackPool = null;
var reentrant = new SntpCallbacks(_ => null, _ => { callbackPool!.Poll(1000); return true; },
    () => 0, () => 0xe0000000UL << 32, Destroy: () => dropped++);
using (callbackPool = new SntpPool(new[] { new SntpSource(reentrant) }, 1, 1000, 1UL << 32)) {
    callbackPool.Start(1000); callbackPool.Poll(1000);
    try { callbackPool.Poll(1000); throw new Exception("Pool reentry accepted"); }
    catch (SntpPoolCallbackException e) { Require(e.Outcome is not null, "Copied callback failure outcome"); }
    Require(!callbackPool.Stop().Running, "Failed callback retires entire round");
}
Require(dropped == 5, "Failed callback driver released once");
bool clockFailed = false;
int secondarySends = 0;
var sharedClock = callbacks with {
    MonotonicMilliseconds = () => clockFailed ? throw new InvalidOperationException("Clock unavailable") : 0UL
};
var secondary = callbacks with { Transmit = _ => { secondarySends++; return true; } };
using (var pool = new SntpPool(new[] { new SntpSource(sharedClock), new SntpSource(secondary) }, 1, 1000, 1UL << 32)) {
    pool.Start(1000);
    Require(pool.Poll(1000).Source == 0, "First source admitted");
    Require(pool.Poll(1000).Query.Event == 2 && pool.Poll(1000).Query.Event == 6, "First source sampled");
    Require(pool.Poll(1000).Source == 1, "Second source admitted");
    clockFailed = true;
    try { pool.Poll(1000); throw new Exception("Failed clock accepted"); }
    catch (SntpPoolCallbackException e) { Require(e.InnerException is InvalidOperationException, "Original clock error"); }
    Require(secondarySends == 0 && !pool.Stop().Running, "Failed shared clock must prevent secondary I/O");
}
Require(dropped == 7, "Clock failure releases each driver once");
using (var entered = new ManualResetEventSlim())
using (var released = new ManualResetEventSlim()) {
    var heldDriver = callbacks with { Transmit = _ => {
        entered.Set();
        if (!released.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("Driver not released");
        return true;
    } };
    using var pool = new SntpPool(new[] { new SntpSource(heldDriver) }, 1, 1000, 1UL << 32);
    pool.Start(1000);
    pool.Poll(1000);
    var pending = Task.Run(() => pool.Poll(1000));
    void RequireBusy(Action call) {
        try { call(); }
        catch (InvalidOperationException e) when (e.Message.Contains("busy")) { return; }
        throw new Exception("Concurrent operation entered an active pool");
    }
    try {
        Require(entered.Wait(TimeSpan.FromSeconds(5)), "Transmit callback entered");
        RequireBusy(() => pool.Poll(1000));
        RequireBusy(() => pool.Stop());
        RequireBusy(pool.Dispose);
        Require(dropped == 7, "Active driver was not destroyed");
    } finally {
        released.Set();
        Require(pending.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult().Query.Event == 2,
            "Original poll completed");
    }
    pool.Dispose();
}
Require(dropped == 8, "Concurrent pool driver released once");
var ticks = new Queue<ulong>();
ulong now = 0;
var timed = callbacks with {
    MonotonicMilliseconds = () => {
        if (ticks.TryDequeue(out var tick)) now = tick;
        return now;
    }
};
using (var pool = new SntpPool(new[] { new SntpSource(timed), new SntpSource(callbacks) },
    1, 1000, 1UL << 32, timeoutMilliseconds: 100)) {
    pool.Start(1000);
    Require(pool.Poll(1000).Source == 0 && pool.Poll(1000).Query.Event == 2, "First timed query");
    foreach (ulong tick in new ulong[] { 1, 2, 3, 4, 100 }) ticks.Enqueue(tick);
    var late = pool.Poll(1000);
    Require(late.Action == 3 && late.Source == 0 && late.Query.Error == 7 && late.Running &&
        late.Query.Sample is null, "Late peer cannot publish a sample");
    Require(pool.Poll(1000).Source == 1 && pool.Poll(1000).Query.Event == 2 &&
        pool.Poll(1000).Query.Event == 6, "Round continues with second peer");
    var selected = pool.Poll(1000);
    Require(selected.Action == 4 && selected.Source == 1 && selected.Agreeing == 1, "Second peer selected");
}
Require(dropped == 10, "Timed pool releases both drivers once");
now = ulong.MaxValue - 99;
var nearLimit = callbacks with { MonotonicMilliseconds = () => now };
using (var pool = new SntpPool(new[] { new SntpSource(nearLimit) },
    1, 1000, 1UL << 32, timeoutMilliseconds: 100)) {
    Require(pool.Start(ulong.MaxValue).Running, "Start round near timer limit");
    Require(pool.Poll(ulong.MaxValue).PeerDeadlineMilliseconds == ulong.MaxValue,
        "Peer timeout is capped without wrapping");
    Require(pool.Poll(ulong.MaxValue).Query.Event == 2, "Send near timer limit");
    now = ulong.MaxValue - 1;
    Require(pool.Poll(ulong.MaxValue).Query.Event == 6, "Receive near timer limit");
    var selected = pool.Poll(ulong.MaxValue);
    Require(selected.Action == 4 && selected.ReceivedMilliseconds == now &&
        selected.Query.NextAllowedMilliseconds == ulong.MaxValue, "Preserve full-width receipt and cooldown");
}
Require(dropped == 11, "Timer-limit pool releases driver once");
Console.WriteLine("SNTP callback smoke passed");
