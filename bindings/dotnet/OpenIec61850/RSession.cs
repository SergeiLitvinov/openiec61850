using System.Runtime.InteropServices;

namespace OpenIec61850;

public sealed record RSessionHeader(uint Kind, uint Sequence, uint KeyId, uint TimeOfNextKey=0, ushort TimeToNextKey=0) {
    public override string ToString() => $"RSessionHeader {{ Kind = {Kind} }}";
    internal RHeader Native => new() { Kind=Kind, Sequence=Sequence, KeyId=KeyId, NextKey=TimeOfNextKey, ToNextKey=TimeToNextKey };
    internal static RSessionHeader Copy(RHeader value) => new(value.Kind, value.Sequence, value.KeyId, value.NextKey, value.ToNextKey);
}
/// <summary>Trusted ingress identity. Source/generation must be admitted outside packet parsing.</summary>
public sealed record RSessionScope(ulong Source, uint KeyId, ulong Generation) {
    public override string ToString() => nameof(RSessionScope);
    internal RScope Native => new() { Source=Source, KeyId=KeyId, Generation=Generation };
    internal static RSessionScope Copy(RScope value) => new(value.Source, value.KeyId, value.Generation);
}
/// <summary>Explicit version-2 wire policy; payload length 1=APDU, 2=APDU+2;
/// HMAC256 length 0=actual32, 1=reported16/verified32. No automatic fallback.</summary>
public sealed record RSessionPolicy(uint PayloadLength=1, uint Hmac256Length=0,
    int MaximumDatagram=65507, int MaximumPayloads=64, int MaximumApdu=65533) {
    /// <summary>Checks the outgoing policy against the pinned upstream receiver without accessing keys.</summary>
    public void ValidatePinnedReceiver(RSessionSecurity security, uint protocolVersion=2) {
        ArgumentNullException.ThrowIfNull(security);
        Runtime.RequireLoaded();
        int status=RNative.ValidatePinnedReceiver(protocolVersion, security.Encryption, security.Signature,
            security.AllowUnprotected ? (byte)1 : (byte)0, Native);
        if (status !=0) throw new RSessionException(status);
    }
    internal RPolicy Native {
        get {
            if (PayloadLength is <1 or >2 || Hmac256Length >1 || MaximumDatagram is <31 or >65507 ||
                MaximumPayloads is <1 or >64 || MaximumApdu is <1 or >65533)
                throw new ArgumentOutOfRangeException(nameof(RSessionPolicy));
            return new() { PayloadLength=PayloadLength, HmacLength=Hmac256Length,
                Limits=new() { Datagram=(nuint)MaximumDatagram, Payloads=(nuint)MaximumPayloads, Apdu=(nuint)MaximumApdu } };
        }
    }
}
/// <summary>Explicit security: encryption 0/1/2=none/AES128-GCM/AES256-GCM;
/// signature 0/1/2/3=none/HMAC-SHA256-80/128/256, 5=V2 GMAC-128, 6/7/8=HMAC-SHA3-256 with 80/128/256-bit tags. Owns a private managed key copy.
/// Dispose erases that copy; original caller bytes and runtime copies remain caller concerns.</summary>
public sealed class RSessionSecurity : IDisposable {
    public uint KeyId { get; }
    public uint Encryption { get; }
    public uint Signature { get; }
    public bool AllowUnprotected { get; }
    private readonly object gate = new();
    private byte[]? key;
    public RSessionSecurity(uint keyId, byte[] key, uint encryption=0, uint signature=0, bool allowUnprotected=false) {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length >64) throw new ArgumentOutOfRangeException(nameof(key));
        KeyId=keyId; Encryption=encryption; Signature=signature; AllowUnprotected=allowUnprotected;
        this.key=(byte[])key.Clone();
    }
    internal RKey Borrow() {
        lock (gate) { ObjectDisposedException.ThrowIf(key is null, this); return new(this, key!); }
    }
    public void Dispose() {
        lock (gate) { if (key is not null) { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); key=null; } }
    }
}
/// <summary>APDU bytes, never an Ethernet frame. Input bytes are copied during Prepare.</summary>
public sealed record RSessionPayload(uint Kind, ushort AppId, byte[] Apdu, bool Simulation=false) {
    public override string ToString() => $"RSessionPayload {{ Kind = {Kind}, Simulation = {Simulation} }}";
}
/// <summary>Owned historical copies; no workspace pointer or live source authority escapes.</summary>
public sealed record RSessionMessage(RSessionHeader Header, IReadOnlyList<RSessionPayload> Payloads) {
    public override string ToString() => nameof(RSessionMessage);
}
public sealed record RSessionSenderInfo(nuint PendingOctets, uint? NextSequence) {
    public override string ToString() => $"RSessionSenderInfo {{ PendingOctets = {PendingOctets} }}";
}
public sealed record RSessionReceiverInfo(RSessionScope Scope, uint? Highest) {
    public override string ToString() => nameof(RSessionReceiverInfo);
}
/// <summary>Copied replay checkpoint. The application owns persistence and rollback protection.</summary>
public sealed record RSessionReplaySnapshot(RSessionScope Scope, ulong Seen, uint? Highest,
    uint Kind, uint ProtocolVersion, uint Encryption, uint Signature, uint PayloadLength, uint Hmac256Length) {
    public override string ToString() => $"RSessionReplaySnapshot {{ Kind = {Kind}, ProtocolVersion = {ProtocolVersion} }}";
    internal RReplaySnapshot Native => new() { Scope=Scope.Native, Seen=Seen, Highest=Highest.GetValueOrDefault(),
        HasHighest=Highest.HasValue ? (byte)1 : (byte)0, Kind=Kind, Version=ProtocolVersion, Encryption=Encryption,
        Signature=Signature, PayloadLength=PayloadLength, Hmac256Length=Hmac256Length };
    internal static RSessionReplaySnapshot Copy(RReplaySnapshot value) => new(RSessionScope.Copy(value.Scope),
        value.Seen, value.HasHighest !=0 ? value.Highest : null, value.Kind, value.Version,
        value.Encryption, value.Signature, value.PayloadLength, value.Hmac256Length);
}
public sealed class RSessionException : Exception {
    public int Status { get; }
    internal RSessionException(int status) : base($"R-Session operation failed: status={status}") { Status=status; }
}
public sealed class RSessionCallbackException : Exception {
    public override string ToString() => $"{nameof(RSessionCallbackException)}: {Message}";
    internal RSessionCallbackException(Exception cause)
        : base("R-Session callback failed; external effects and reserved epochs are not rolled back.", cause) { }
}
internal sealed class REpochReservation {
    internal readonly RNative.ReserveEpoch Callback;
    private Exception? failure;
    internal REpochReservation(Func<byte[]?> reserve) {
        ArgumentNullException.ThrowIfNull(reserve);
        Callback=(_, output) => {
            try {
                var prefix=reserve();
                if (prefix is null) return 0;
                if (prefix.Length !=8) throw new ArgumentException("Reserved epoch must contain exactly 8 bytes.");
                Marshal.Copy(prefix, 0, output, 8); return 1;
            } catch (Exception cause) { failure=cause; return -1; }
        };
    }
    internal void Complete(int status) {
        GC.KeepAlive(Callback);
        if (failure is not null) throw new RSessionCallbackException(failure);
        RSession.Check(status);
    }
}
/// <summary>Exclusive managed owner. Concurrent calls and callback reentry are rejected.</summary>
public abstract class RSession : IDisposable {
    private protected RSession() { }
    private readonly object gate = new();
    private bool active;
    private protected RSessionHandle Handle = null!;
    internal static void Check(int status) { if (status !=0) throw new RSessionException(status); }
    private protected T Exclusive<T>(Func<T> action) {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("R-Session handle is busy.");
        try {
            if (active) throw new InvalidOperationException("R-Session callback reentry is forbidden.");
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            active=true;
            try { return action(); } finally { active=false; }
        } finally { Monitor.Exit(gate); }
    }
    public void Dispose() {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("R-Session handle is busy.");
        try {
            if (active) throw new InvalidOperationException("R-Session callback reentry is forbidden.");
            Handle.Dispose();
        } finally { Monitor.Exit(gate); }
    }
}
/// <summary>Original native sender with owned stable arena/key/packet memory.
/// The exact 8-byte nonce prefix must be externally provisioned globally unique per key epoch.
/// No sockets, automatic retries or nonce/key generation. Managed operations allocate.</summary>
public sealed class RSessionSender : RSession {
    private readonly RSessionPolicy policy;
    private RSessionSender(RSessionSecurity security, RSessionPolicy? policy) {
        Runtime.RequireLoaded(); this.policy=policy ?? new();
        _=this.policy.Native;
        var key=security.Borrow();
        try { Handle=new(true, key, this.policy.MaximumDatagram); } catch { key.Dispose(); throw; }
    }
    public RSessionSender(RSessionHeader header, RSessionSecurity security, byte[] noncePrefix, RSessionPolicy? policy=null)
        : this(header, security, noncePrefix, policy, 2) { }
    /// <summary>Explicit fixed wire version (1 or 2); V1 encryption is refused by the native engine.</summary>
    public RSessionSender(RSessionHeader header, RSessionSecurity security, byte[] noncePrefix, RSessionPolicy? policy, uint protocolVersion)
        : this(security, policy) {
        try {
            if (protocolVersion is not (1 or 2)) throw new ArgumentOutOfRangeException(nameof(protocolVersion));
            var config=new RSenderConfig { Abi=1, Header=header.Native, Security=Handle.Key.Native,
                Policy=this.policy.Native, Prefix=RPrefix.From(noncePrefix), Packet=Handle.Packet, Capacity=(nuint)this.policy.MaximumDatagram };
            Check(protocolVersion ==2 ? RNative.SenderInit(Handle, Handle.Size, config) :
                RNative.SenderInitVersion(Handle, Handle.Size, config, protocolVersion));
            Handle.Live=true;
        } catch { Handle.Dispose(); throw; }
    }
    /// <summary>Try once; null means WouldBlock. The callback returns eight durably committed,
    /// globally coordinated bytes or null. Persistence/anti-rollback remains a backend obligation.
    /// Consumed allocations are never rolled back, including callback exceptions or unused senders.</summary>
    public static RSessionSender? TryCreateReserved(RSessionHeader header, RSessionSecurity security,
        Func<byte[]?> reserve, RSessionPolicy? policy=null) {
        var source=new REpochReservation(reserve);
        var sender=new RSessionSender(security, policy);
        try {
            int status=RNative.SenderInitReserved(sender.Handle, sender.Handle.Size, new() {
                Abi=1, Header=header.Native, Security=sender.Handle.Key.Native, Policy=sender.policy.Native,
                Packet=sender.Handle.Packet, Capacity=(nuint)sender.policy.MaximumDatagram },
                source.Callback, IntPtr.Zero, out byte ready);
            source.Complete(status);
            if (ready ==0) { sender.Dispose(); return null; }
            sender.Handle.Live=true; return sender;
        } catch { sender.Dispose(); throw; }
    }
    public nuint Prepare(IEnumerable<RSessionPayload> payloads) => Exclusive(() => {
        ArgumentNullException.ThrowIfNull(payloads);
        var buffers=new List<Buffer>();
        var descriptors=new RPayload[policy.MaximumPayloads];
        int remaining=policy.MaximumDatagram;
        IntPtr scratch=IntPtr.Zero;
        try {
            foreach (var value in payloads) {
                int i=buffers.Count;
                if (i == descriptors.Length) throw new ArgumentException("Too many payloads.");
                ArgumentNullException.ThrowIfNull(value.Apdu);
                if (value.Apdu.Length ==0 || value.Apdu.Length >policy.MaximumApdu) throw new ArgumentException("APDU outside policy.");
                if (value.Apdu.Length >remaining) throw new RSessionException(4); // OPENIEC61850_STATUS_RESOURCE_LIMIT
                remaining-=value.Apdu.Length;
                var buffer=new Buffer(value.Apdu); buffers.Add(buffer);
                descriptors[i]=new() { Kind=value.Kind, Simulation=(byte)(value.Simulation ? 1 : 0), AppId=value.AppId, Apdu=buffer.Span };
            }
            if (buffers.Count ==0) throw new ArgumentException("At least one payload is required.");
            scratch=Marshal.AllocHGlobal(policy.MaximumDatagram); RMemory.Clear(scratch, policy.MaximumDatagram);
            Check(RNative.Prepare(Handle, Handle.Size, descriptors, (nuint)buffers.Count, scratch,
                (nuint)policy.MaximumDatagram, out nuint written)); return written;
        } finally {
            if (scratch !=IntPtr.Zero) { RMemory.Clear(scratch, policy.MaximumDatagram); Marshal.FreeHGlobal(scratch); }
            foreach (var buffer in buffers) { RMemory.Clear(buffer.Span.Data, checked((int)buffer.Span.Length)); buffer.Dispose(); }
        }
    });
    /// <summary>One whole send. False means would-block, retaining byte-identical output.</summary>
    public bool Flush(Func<byte[], bool> transmit) => Exclusive(() => {
        ArgumentNullException.ThrowIfNull(transmit); Exception? failure=null;
        RNative.Transmit callback=(_, pointer, length) => {
            try { return transmit(RMemory.Copy(pointer, length)) ? checked((nint)length) : -1; }
            catch (Exception cause) { failure=cause; return -3; }
        };
        int status=RNative.Flush(Handle, Handle.Size, callback, IntPtr.Zero, out byte sent);
        GC.KeepAlive(callback);
        if (failure is not null) throw new RSessionCallbackException(failure);
        Check(status); return sent !=0;
    });
    public void Discard() => Exclusive(() => { Check(RNative.Discard(Handle, Handle.Size)); return 0; });
    public RSessionSenderInfo Info() => Exclusive(() => {
        Check(RNative.SenderInfo(Handle, Handle.Size, out var info));
        return new RSessionSenderInfo(info.Pending, info.HasNext !=0 ? info.Next : null);
    });
    /// <summary>Drain/discard output first; same key ID requires fresh material and prefix must advance.</summary>
    public void Rekey(RSessionHeader header, RSessionSecurity security, byte[] noncePrefix) => Exclusive(() => {
        var prefix=RPrefix.From(noncePrefix); var key=security.Borrow();
        try { Check(RNative.SenderRekey(Handle, Handle.Size, new() { Header=header.Native, Security=key.Native, Prefix=prefix })); }
        catch { key.Dispose(); throw; }
        var old=Handle.Key; Handle.Key=key; old.Dispose(); return 0;
    });
    /// <summary>One reservation; false preserves the old key/epoch. Backend allocations may remain
    /// consumed on refusal. Receiver replay generation is separate and never changed here.</summary>
    public bool RekeyReserved(RSessionHeader header, RSessionSecurity security, Func<byte[]?> reserve) => Exclusive(() => {
        var source=new REpochReservation(reserve); var key=security.Borrow();
        bool installed=false;
        try {
            int status=RNative.SenderRekeyReserved(Handle, Handle.Size, new() { Header=header.Native, Security=key.Native },
                source.Callback, IntPtr.Zero, out byte ready);
            source.Complete(status); installed=ready !=0;
            if (installed) { var old=Handle.Key; Handle.Key=key; old.Dispose(); }
            return installed;
        } finally { if (!installed) key.Dispose(); }
    });
}
/// <summary>Original replay window for one trusted source. Consumer must atomically admit all
/// payloads before returning true. False or exception does not commit replay; external side
/// effects are not rolled back. No ingress source is inferred from untrusted packet fields.</summary>
public sealed class RSessionReceiver : RSession {
    private readonly RSessionPolicy policy;
    public RSessionReceiver(uint kind, RSessionScope scope, RSessionSecurity security, RSessionPolicy? policy=null)
        : this(kind, scope, security, policy, 2) { }
    /// <summary>Explicit fixed receive version; no packet-driven fallback or algorithm selection.</summary>
    public RSessionReceiver(uint kind, RSessionScope scope, RSessionSecurity security, RSessionPolicy? policy, uint protocolVersion) {
        if (protocolVersion is not (1 or 2)) throw new ArgumentOutOfRangeException(nameof(protocolVersion));
        Runtime.RequireLoaded(); this.policy=policy ?? new(); var wire=this.policy.Native;
        var key=security.Borrow();
        try { Handle=new(false, key, 0); } catch { key.Dispose(); throw; }
        try {
            var config=new RReceiverConfig { Abi=1, Kind=kind, Scope=scope.Native, Security=key.Native, Policy=wire };
            Check(protocolVersion ==2 ? RNative.ReceiverInit(Handle, Handle.Size, config) :
                RNative.ReceiverInitVersion(Handle, Handle.Size, config, protocolVersion));
            Handle.Live=true;
        } catch { Handle.Dispose(); throw; }
    }
    private static RSessionMessage CopyMessage(IntPtr header, IntPtr payloads, nuint count) {
        var h=Marshal.PtrToStructure<RHeader>(header);
        var values=new RSessionPayload[checked((int)count)];
        for (int i=0; i<values.Length; i++) {
            var value=Marshal.PtrToStructure<RPayload>(IntPtr.Add(payloads, checked(i*Marshal.SizeOf<RPayload>())));
            values[i]=new(value.Kind, value.AppId, RMemory.Copy(value.Apdu.Data, value.Apdu.Length), value.Simulation !=0);
        }
        return new(RSessionHeader.Copy(h), Array.AsReadOnly(values));
    }
    private static RNative.Consumer ConsumerCallback(Func<RSessionMessage, bool> consumer, Action<Exception> failed) =>
        (_, header, payloads, count) => {
            try { return consumer(CopyMessage(header, payloads, count)) ? (byte)1 : (byte)0; }
            catch (Exception cause) { failed(cause); return 2; }
        };
    public bool Receive(byte[] packet, RSessionScope scope, Func<RSessionMessage, bool> consumer) {
        ArgumentNullException.ThrowIfNull(consumer);
        return ReceiveCore(packet, scope, consumer, null);
    }
    /// <summary>Offer the message and proposed checkpoint in the same admission callback.</summary>
    public bool ReceiveCheckpointed(byte[] packet, RSessionScope scope, Func<RSessionMessage, RSessionReplaySnapshot, bool> consumer) {
        ArgumentNullException.ThrowIfNull(consumer);
        return ReceiveCore(packet, scope, null, consumer);
    }
    private bool ReceiveCore(byte[] packet, RSessionScope scope, Func<RSessionMessage, bool>? original,
        Func<RSessionMessage, RSessionReplaySnapshot, bool>? checkpoint) => Exclusive(() => {
        ArgumentNullException.ThrowIfNull(packet);
        if (packet.Length ==0 || packet.Length >policy.MaximumDatagram) throw new ArgumentException("Datagram outside policy.");
        using var input=new Buffer(packet);
        IntPtr workspace=Marshal.AllocHGlobal(packet.Length);
        Exception? failure=null;
        Delegate callback=checkpoint is null ? ConsumerCallback(original!, cause => failure=cause) :
            CheckpointCallback(checkpoint, cause => failure=cause);
        try {
            RMemory.Clear(workspace, packet.Length);
            var request=new RReceive { Scope=scope.Native, Packet=input.Span, Workspace=workspace,
                Capacity=(nuint)packet.Length, Consumer=Marshal.GetFunctionPointerForDelegate(callback) };
            int status=checkpoint is null ? RNative.Receive(Handle, Handle.Size, request) :
                RNative.ReceiveCheckpointed(Handle, Handle.Size, request);
            GC.KeepAlive(callback);
            if (failure is not null) throw new RSessionCallbackException(failure);
            if (status ==100) return false;
            Check(status); return true;
        } finally {
            RMemory.Clear(workspace, packet.Length); Marshal.FreeHGlobal(workspace);
            RMemory.Clear(input.Span.Data, packet.Length);
        }
    });
    private static RNative.CheckpointConsumer CheckpointCallback(
        Func<RSessionMessage, RSessionReplaySnapshot, bool> consumer, Action<Exception> fail) =>
        (_, header, payloads, count, snapshot) => {
            try {
                return consumer(CopyMessage(header, payloads, count),
                    RSessionReplaySnapshot.Copy(Marshal.PtrToStructure<RReplaySnapshot>(snapshot))) ? (byte)1 : (byte)0;
            } catch (Exception cause) { fail(cause); return 2; }
        };
    public RSessionReplaySnapshot ReplaySnapshot() => Exclusive(() => {
        Check(RNative.ReceiverSnapshot(Handle, Handle.Size, out var snapshot));
        return RSessionReplaySnapshot.Copy(snapshot);
    });
    public void RestoreReplay(RSessionReplaySnapshot snapshot) => Exclusive(() => {
        ArgumentNullException.ThrowIfNull(snapshot);
        Check(RNative.ReceiverRestore(Handle, Handle.Size, snapshot.Native));
        return 0;
    });
    /// <summary>Restore into an empty receiver using an independently trusted checkpoint floor.</summary>
    public void RestoreReplayAtLeast(RSessionReplaySnapshot snapshot, RSessionReplaySnapshot floor) => Exclusive(() => {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(floor);
        Check(RNative.ReceiverRestoreAtLeast(Handle, Handle.Size, snapshot.Native, floor.Native));
        return 0;
    });
    /// <summary>Poll an admitted peer once. The reader receives the capacity and returns a
    /// complete datagram or null when empty. It must report truncation by throwing.
    /// Returns null when empty, false on consumer refusal, or true after replay commit.</summary>
    public bool? Poll(Func<int, byte[]?> read, RSessionScope scope, Func<RSessionMessage, bool> consumer) {
        ArgumentNullException.ThrowIfNull(consumer);
        return PollCore(read, scope, consumer, null);
    }
    /// <summary>Poll once and offer the message and proposed checkpoint in the same admission callback.</summary>
    public bool? PollCheckpointed(Func<int, byte[]?> read, RSessionScope scope,
        Func<RSessionMessage, RSessionReplaySnapshot, bool> consumer) {
        ArgumentNullException.ThrowIfNull(consumer);
        return PollCore(read, scope, null, consumer);
    }
    private bool? PollCore(Func<int, byte[]?> read, RSessionScope scope, Func<RSessionMessage, bool>? original,
        Func<RSessionMessage, RSessionReplaySnapshot, bool>? checkpoint) => Exclusive<bool?>(() => {
        ArgumentNullException.ThrowIfNull(read);
        int capacity=checked(policy.MaximumDatagram+1);
        var zeros=new byte[capacity];
        using var input=new Buffer(zeros);
        using var workspace=new Buffer(zeros);
        Exception? failure=null;
        Delegate callback=checkpoint is null ? ConsumerCallback(original!, cause => failure=cause) :
            CheckpointCallback(checkpoint, cause => failure=cause);
        RNative.ReadDatagram driver=(_, output, length) => {
            try {
                byte[]? data=read(checked((int)length));
                if (data is null) return -1;
                if ((nuint)data.Length >= length) return -2;
                if (data.Length !=0) Marshal.Copy(data, 0, output, data.Length);
                return data.Length;
            } catch (Exception cause) { failure=cause; return -3; }
        };
        try {
            var request=new RPoll {
                Scope=scope.Native, Packet=input.Span.Data, PacketCapacity=(nuint)capacity,
                Workspace=workspace.Span.Data, WorkspaceCapacity=(nuint)capacity,
                Read=Marshal.GetFunctionPointerForDelegate(driver),
                Consumer=Marshal.GetFunctionPointerForDelegate(callback)
            };
            int status=checkpoint is null ? RNative.Poll(Handle, Handle.Size, request, out byte received) :
                RNative.PollCheckpointed(Handle, Handle.Size, request, out received);
            GC.KeepAlive(driver); GC.KeepAlive(callback);
            if (failure is not null) throw new RSessionCallbackException(failure);
            if (status ==100) return false;
            Check(status);
            return received !=0 ? true : null;
        } finally {
            RMemory.Clear(workspace.Span.Data, capacity);
            RMemory.Clear(input.Span.Data, capacity);
        }
    });
    public RSessionReceiverInfo Info() => Exclusive(() => {
        Check(RNative.ReceiverInfo(Handle, Handle.Size, out var info));
        return new RSessionReceiverInfo(RSessionScope.Copy(info.Scope), info.HasHighest !=0 ? info.Highest : null);
    });
    public void Rekey(RSessionScope scope, RSessionSecurity security) => Exclusive(() => {
        var key=security.Borrow();
        try { Check(RNative.ReceiverRekey(Handle, Handle.Size, scope.Native, key.Native)); }
        catch { key.Dispose(); throw; }
        var old=Handle.Key; Handle.Key=key; old.Dispose(); return 0;
    });
}
