using OpenIec61850;

if (args.Length !=1) throw new ArgumentException("native-library");
OpenIec61850.Runtime.Load(args[0]);
void Require(bool value, string message) { if (!value) throw new Exception(message); }
void Rejected(Action action) {
    try { action(); } catch (RSessionException) { return; }
    throw new Exception("Expected native refusal.");
}
string[] Diagnostics(uint marker) {
    var scope = new RSessionScope(marker, marker, marker);
    var header = new RSessionHeader(1, marker, marker, marker, (ushort)marker);
    var payload = new RSessionPayload(1, (ushort)marker, [(byte)marker]);
    var snapshot = new RSessionReplaySnapshot(scope, marker, marker, 1, 2, 0, 0, 1, 0);
    Require(snapshot.Scope.Source == marker, "Checkpoint identity");
    return [header.ToString(), payload.ToString(), new RSessionMessage(header, [payload]).ToString(),
        snapshot.ToString(), scope.ToString(), new RSessionReceiverInfo(scope, marker).ToString(),
        new RSessionSenderInfo(0, marker).ToString()];
}
Require(Diagnostics(32101).SequenceEqual(Diagnostics(43202)), "Routed diagnostics exposed identity or replay position");
byte[] Prefix(byte epoch) => [epoch, 0, 0, 0, 0, 0, 0, 0];
RSessionSecurity Security(uint encryption, uint signature, byte fill=1) => new(7,
    encryption !=0 || signature !=0 ? Enumerable.Repeat(fill, encryption ==2 ? 32 : 16).ToArray() : [],
    encryption, signature, encryption ==0 && signature ==0);
{
    var policy=new RSessionPolicy();
    using var gcm=new RSessionSecurity(7, [], encryption:1);
    using var hmac=Security(0, 3);
    using var combined=Security(1, 2);
    policy.ValidatePinnedReceiver(gcm);
    policy.ValidatePinnedReceiver(hmac, protocolVersion:1);
    Rejected(() => policy.ValidatePinnedReceiver(combined));
    Rejected(() => new RSessionPolicy(PayloadLength:2).ValidatePinnedReceiver(gcm));
}
foreach (uint kind in new uint[] {1, 2}) {
    var policy=new RSessionPolicy(MaximumDatagram:128, MaximumPayloads:4, MaximumApdu:128);
    using var key=Security(1, 3);
    var scope=new RSessionScope(42, 7, 1);
    using var sender=new RSessionSender(new(kind, 17, 7), key, Prefix((byte)kind), policy);
    using var receiver=new RSessionReceiver(kind, scope, key, policy);
    IEnumerable<RSessionPayload> Oversized() {
        yield return new(kind, 1, new byte[80]);
        yield return new(kind, 1, new byte[49]);
        throw new Exception("Consumed input beyond aggregate limit");
    }
    var initial=sender.Info();
    Rejected(() => sender.Prepare(Oversized()));
    Require(sender.Info()==initial, "Refusal changed idle sender");
    int size=checked((int)sender.Prepare([new(kind, 1, [1]), new(kind, 1, [2])]));
    sender.Discard();
    var shared=new byte[129-size];
    IEnumerable<RSessionPayload> Exact() {
        yield return new(kind, 1, shared);
        Array.Fill(shared, (byte)42);
        yield return new(kind, 1, [2]);
    }
    Require(sender.Prepare(Exact())==128, "Exact wire limit");
    var before=sender.Info();
    byte[]? saved=null;
    Require(!sender.Flush(p => { saved=p; return false; }), "Expected would-block");
    Rejected(() => sender.Prepare(Oversized()));
    Require(sender.Info()==before, "Refusal changed pending sender");
    Require(sender.Flush(p => p.SequenceEqual(saved!)), "Expected identical retry");
    Require(receiver.Receive(saved!, scope, m => m.Payloads.Count==2 &&
        m.Payloads[0].Apdu.SequenceEqual(new byte[shared.Length]) &&
        m.Payloads[1].Apdu.SequenceEqual(new byte[] {2})), "Snapshot of yielded payload");
    Rejected(() => sender.Prepare([new(kind, 1, new byte[shared.Length+1]), new(kind, 1, [2])]));
}
foreach (bool poll in new[] { false, true }) {
    using var key=Security(1, 3);
    var policy=new RSessionPolicy(2, 0, 512, 2, 64);
    var scope=new RSessionScope(42, 7, 1);
    using var sender=new RSessionSender(new(2, 17, 7), key, Prefix(1), policy);
    using var receiver=new RSessionReceiver(2, scope, key, policy);
    var packets=new List<byte[]>();
    for (int i=0; i<65; i++) {
        sender.Prepare([new(2, 0x4000, [0x60, 1, 0])]);
        Require(sender.Flush(data => { packets.Add(data); return true; }), "Prepare checkpoint datagram");
    }
    byte[] packet=packets[64];
    bool? Admit(Func<RSessionMessage, RSessionReplaySnapshot, bool> consumer) =>
        poll ? receiver.PollCheckpointed(_ => packet, scope, consumer) : receiver.ReceiveCheckpointed(packet, scope, consumer);
    if (poll) Require(receiver.PollCheckpointed(_ => null, scope,
        (_, _) => throw new Exception("Empty poll reached application")) is null, "Empty checkpoint poll");
    Require(Admit((_, _) => false) ==false, "Checkpoint refusal");
    Require(receiver.ReplaySnapshot().Highest is null, "Refusal preserves checkpoint");
    RSessionReplaySnapshot? saved=null;
    Require(Admit((_, candidate) => { saved=candidate; return true; }) ==true, "Checkpoint commit");
    packet=packets[1];
    Require(Admit((_, candidate) => { saved=candidate; return true; }) ==true, "Checkpoint out-of-order commit");
    Require(saved!.Seen == ((1UL << 63) | 1), "Checkpoint preserves the oldest replay bit");
    Require(receiver.ReplaySnapshot() ==saved, "Committed checkpoint must match candidate");
    receiver.Dispose();
    using var restored=new RSessionReceiver(2, scope, key, policy);
    Rejected(() => restored.RestoreReplay(saved! with { ProtocolVersion=1 }));
    Rejected(() => restored.RestoreReplayAtLeast(saved! with { Seen=1 }, saved!));
    Require(restored.ReplaySnapshot().Highest is null, "Stale checkpoint preserves empty receiver");
    restored.RestoreReplayAtLeast(saved!, saved!);
    foreach (int index in new[] { 0, 1, 64 })
        Rejected(() => restored.Receive(packets[index], scope, _ => throw new Exception("Replay reached application")));
    Require(restored.Receive(packets[2], scope, _ => true), "Previously unseen datagram within window");
}
{
    using var key=Security(1, 3);
    var policy=new RSessionPolicy(2, 0, 512, 2, 64);
    var scope=new RSessionScope(42, 7, 1);
    using var sender=new RSessionSender(new(2, 17, 7), key, Prefix(1), policy);
    using var receiver=new RSessionReceiver(2, scope, key, policy);
    sender.Prepare([new(2, 0x4000, [0x60, 1, 0])]);
    byte[] packet=[];
    Require(sender.Flush(data => { packet=data; return true; }), "Prepare poll datagram");
    bool Unexpected(RSessionMessage _) => throw new Exception("Unexpected consumer call");
    Require(receiver.Poll(_ => null, scope, Unexpected) is null, "Empty queue");
    Rejected(() => receiver.Poll(capacity => new byte[capacity], scope, Unexpected));
    try {
        receiver.Poll(_ => throw new IOException("driver failed"), scope, Unexpected);
        throw new Exception("Expected driver refusal");
    } catch (RSessionCallbackException error) when (error.InnerException is IOException) { }
    Require(receiver.Poll(_ => packet, scope, _ => false) ==false, "Consumer refusal");
    Require(receiver.Info().Highest is null, "Refusal preserves replay");
    Require(receiver.Poll(_ => packet, scope, message => message.Payloads.Count ==1) ==true, "Commit");
    Rejected(() => receiver.Poll(_ => packet, scope, Unexpected));
}
int v1Profiles=0;
foreach (uint kind in new uint[] {1, 2}) foreach (uint signature in new uint[] {0, 1, 2, 3}) {
    using var key=Security(0, signature);
    var policy=new RSessionPolicy(1, 0, 512, 2, 64);
    var scope=new RSessionScope(42, 7, 1);
    using var sender=new RSessionSender(new(kind, 9, 7), key, Prefix(1), policy, 1);
    using var receiver=new RSessionReceiver(kind, scope, key, policy, 1);
    using var legacy=new RSessionReceiver(kind, scope, key, policy);
    sender.Prepare([new(kind, 1, [1, 2, 3])]);
    byte[]? packet=null;
    Require(sender.Flush(value => { packet=value; return true; }), "V1 send");
    Require(packet![14] ==0 && packet[15] ==1, "V1 wire");
    Rejected(() => legacy.Receive(packet, scope, _ => true));
    Require(legacy.Info().Highest is null, "V1 cannot enter V2 replay window");
    Require(!receiver.Receive(packet, scope, _ => false), "V1 provisional refusal");
    Require(receiver.Receive(packet, scope, _ => true), "V1 receive");
    Rejected(() => receiver.Receive(packet, scope, _ => true));
    using var encrypted=Security(2, signature, 2);
    Rejected(() => sender.Rekey(new(kind, 0, 7), encrypted, Prefix(2)));
    Require(sender.Info().NextSequence ==10, "Rejected encryption preserves sequence");
    Rejected(() => receiver.Rekey(new(42, 7, 2), encrypted));
    Require(receiver.Info().Highest ==9, "Rejected encryption preserves replay");
    Rejected(() => { using var invalid=new RSessionSender(new(kind, 0, 7), encrypted, Prefix(3), policy, 1); });
    Rejected(() => { using var invalid=new RSessionReceiver(kind, scope, encrypted, policy, 1); });
    v1Profiles++;
}
Require(v1Profiles ==8, "Complete V1 matrix");
Console.WriteLine($"RSESSION MANAGED V1 PASS profiles={v1Profiles} fixed_version=1 replay=1 encryption_refusal=1");
int profiles=0;
foreach (uint kind in new uint[] {1, 2}) foreach (uint encryption in new uint[] {0, 1, 2})
foreach (uint signature in new uint[] {0, 1, 2, 3}) foreach (uint length in new uint[] {1, 2}) {
    var policy=new RSessionPolicy(length, signature ==3 ? 1U : 0U, 512, 2, 64);
    using var key=Security(encryption, signature);
    var scope=new RSessionScope(42, 7, 1);
    using var sender=new RSessionSender(new(kind, uint.MaxValue, 7, 123, 456), key, Prefix(1), policy);
    using var receiver=new RSessionReceiver(kind, scope, key, policy);
    key.Dispose(); // Native owners retain independent immutable unmanaged key copies.
    byte[] apdu=[0x60, 1, 0];
    sender.Prepare([new(kind, 0x4000, apdu, true), new(kind, 3, [1, 2, 3])]);
    apdu[0]=0xff;
    var attempts=new List<byte[]>();
    Require(!sender.Flush(packet => { attempts.Add(packet); return false; }), "Would-block");
    GC.Collect(); GC.WaitForPendingFinalizers();
    Require(sender.Flush(packet => { attempts.Add(packet); return true; }), "Send");
    Require(attempts[0].SequenceEqual(attempts[1]), "Exact pending retry");
    Require(sender.Info().NextSequence is null, "Exhaustion");
    Rejected(() => sender.Prepare([new(kind, 1, [1])]));
    RSessionMessage? copied=null;
    Require(!receiver.Receive(attempts[0], scope, message => { copied=message; return false; }), "Refusal");
    Require(receiver.Info().Highest is null, "No replay commit on refusal");
    try {
        receiver.Receive(attempts[0], scope, _ => { receiver.Dispose(); return true; });
        throw new Exception("Callback reentry accepted");
    } catch (RSessionCallbackException error) { Require(error.InnerException is InvalidOperationException, "Reentry exception"); }
    Require(receiver.Info().Highest is null, "No replay commit on callback exception");
    Rejected(() => receiver.Receive(attempts[0], new(43, 7, 1), _ => true));
    Rejected(() => receiver.Receive(attempts[0][..^1], scope, _ => throw new Exception("Malformed reached consumer")));
    if (encryption !=0 || signature !=0) {
        var tampered=(byte[])attempts[0].Clone(); tampered[^1]^=1;
        Rejected(() => receiver.Receive(tampered, scope, _ => throw new Exception("Unauthenticated reached consumer")));
    }
    Require(receiver.Receive(attempts[0], scope, _ => true), "Receive");
    Rejected(() => receiver.Receive(attempts[0], scope, _ => true));
    using var unchanged=Security(encryption, signature);
    Rejected(() => receiver.Rekey(new(42, 7, 2), unchanged));
    // Unprotected epochs cannot reuse the same ID/empty material; install a new key ID.
    bool plain=encryption ==0 && signature ==0;
    using var fresh=plain ? new RSessionSecurity(8, [], allowUnprotected:true) : Security(encryption, signature, 2);
    uint id=plain ? 8U : 7U;
    Rejected(() => sender.Rekey(new(kind, 0, id), fresh, Prefix(1)));
    sender.Rekey(new(kind, 0, id), fresh, Prefix(2));
    var next=new RSessionScope(42, id, 2);
    receiver.Rekey(next, fresh);
    Rejected(() => receiver.Receive(attempts[0], next, _ => true));
    sender.Prepare([new(kind, 1, [0x60, 1, 0])]);
    try { sender.Flush(_ => throw new InvalidOperationException("driver")); throw new Exception("Driver exception lost"); }
    catch (RSessionCallbackException) { }
    Require(sender.Info().PendingOctets >0, "Pending preserved");
    byte[]? current=null;
    Require(sender.Flush(packet => { current=packet; return true; }), "Fresh send");
    Require(receiver.Receive(current!, next, _ => true), "Fresh receive");
    Require(receiver.Info().Highest ==0 && receiver.Info().Scope ==next, "Epoch metadata");
    sender.Dispose(); receiver.Dispose(); sender.Dispose(); receiver.Dispose();
    Require(copied!.Header ==new RSessionHeader(kind, uint.MaxValue, 7, 123, 456), "Owned header");
    Require(copied.Payloads.Count ==2 && copied.Payloads[0].Apdu.SequenceEqual(new byte[] {0x60, 1, 0}), "Owned APDU");
    try { sender.Info(); throw new Exception("Disposed sender accepted"); } catch (ObjectDisposedException) { }
    profiles++;
}
using (var key=Security(1, 3)) {
    using var sender=new RSessionSender(new(2, 1, 7), key, Prefix(1), new(MaximumDatagram:512, MaximumPayloads:2, MaximumApdu:64));
    foreach (var values in new RSessionPayload[][] { [], [new(2, 1, new byte[65])], [new(2, 1, [1]), new(2, 1, [1]), new(2, 1, [1])] }) {
        try { sender.Prepare(values); throw new Exception("Invalid payload admitted"); } catch (ArgumentException) { }
        Require(sender.Info().NextSequence ==1, "Invalid shape consumed sequence");
    }
    sender.Prepare([new(2, 1, [1])]);
    Require(!sender.Flush(_ => {
        var thread=new Thread(() => {
            try { sender.Info(); throw new Exception("Concurrent info accepted"); } catch (InvalidOperationException) { }
            try { sender.Dispose(); throw new Exception("Concurrent disposal accepted"); } catch (InvalidOperationException) { }
        });
        thread.Start(); Require(thread.Join(2000), "Concurrent operation blocked"); return false;
    }), "Concurrent checks preserve pending");
    sender.Discard(); Require(sender.Info().NextSequence ==2 && sender.Info().PendingOctets ==0, "Discard consumes sequence");
}
// RAM-only reservation model; no physical persistence claim.
using (var key=Security(1, 3)) using (var fresh=Security(1, 3, 2)) {
    var policy=new RSessionPolicy(MaximumDatagram:512, MaximumPayloads:2, MaximumApdu:64);
    int calls=0; ulong last=0;
    byte[] Reserve() {
        calls++; last++; GC.Collect(); GC.WaitForPendingFinalizers();
        var bytes=BitConverter.GetBytes(last); if (BitConverter.IsLittleEndian) Array.Reverse(bytes); return bytes;
    }
    byte[] Lost() { Reserve(); throw new IOException("Storage result lost"); }
    void CallbackRejected(Action action, Type expected) {
        try { action(); throw new Exception("Callback failure accepted"); }
        catch (RSessionCallbackException error) { Require(error.InnerException?.GetType() ==expected, "Original source exception");
            Require(!error.ToString().Contains("Storage result lost"), "Callback description exposed"); }
    }
    Require(RSessionSender.TryCreateReserved(new(2, 17, 7), key, () => null, policy) is null, "Reservation WouldBlock");
    CallbackRejected(() => RSessionSender.TryCreateReserved(new(2, 17, 7), key, Lost, policy), typeof(IOException));
    foreach (int length in new[] {0, 7, 9})
        CallbackRejected(() => RSessionSender.TryCreateReserved(new(2, 17, 7), key, () => new byte[length], policy), typeof(ArgumentException));
    Rejected(() => RSessionSender.TryCreateReserved(new(2, 0, 8), key, Reserve, policy));
    using (var unencrypted=Security(0, 2))
        Rejected(() => RSessionSender.TryCreateReserved(new(2, 0, 7), unencrypted, Reserve, policy));
    Require(calls ==1, "Static guards precede source");
    using var sender=RSessionSender.TryCreateReserved(new(2, 17, 7), key, Reserve, policy)
        ?? throw new Exception("Missing reserved sender");
    using var receiver=new RSessionReceiver(2, new(42, 7, 1), key, policy);
    byte[] Packet() {
        sender.Prepare([new(2, 1, [0x60, 1, 0])]); byte[]? packet=null;
        Require(!sender.Flush(_ => false), "Retain reserved packet");
        Require(sender.Flush(value => { packet=value; return true; }), "Send reserved packet"); return packet!;
    }
    Require(receiver.Receive(Packet(), new(42, 7, 1), _ => true), "Original reserved key");
    var before=sender.Info();
    Require(!sender.RekeyReserved(new(2, 0, 7), fresh, () => null), "Rekey WouldBlock");
    CallbackRejected(() => sender.RekeyReserved(new(2, 0, 7), fresh, Lost), typeof(IOException));
    CallbackRejected(() => sender.RekeyReserved(new(2, 0, 7), fresh, () => { sender.Dispose(); return Reserve(); }), typeof(InvalidOperationException));
    CallbackRejected(() => sender.RekeyReserved(new(2, 0, 7), fresh, () => new byte[7]), typeof(ArgumentException));
    Rejected(() => sender.RekeyReserved(new(2, 0, 7), fresh, () => new byte[8]));
    Require(sender.Info() ==before && calls ==3, "Refusal preserves old owner/sequence");
    Require(sender.RekeyReserved(new(2, 0, 7), fresh, Reserve), "Reserved key replacement");
    receiver.Rekey(new(42, 7, 2), fresh);
    Require(receiver.Receive(Packet(), new(42, 7, 2), _ => true), "New reserved key");
    sender.Prepare([new(2, 1, [1])]);
    Rejected(() => sender.RekeyReserved(new(2, 0, 7), key, Reserve)); sender.Discard();
    Rejected(() => sender.RekeyReserved(new(2, 0, 7), fresh, Reserve));
    Require(calls ==4, "No retry/pending/same-key source call");
    Console.WriteLine("RSESSION MANAGED EPOCH PASS reservations=4 would_block=1 failure=1 reentry=1 gc=1");
}
Console.WriteLine($"RSESSION MANAGED PASS profiles={profiles} retry=1 replay=1 rekey=1 callback=1 ownership=1");
