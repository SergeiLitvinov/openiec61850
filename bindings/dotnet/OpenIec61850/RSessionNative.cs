using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenIec61850;

[StructLayout(LayoutKind.Sequential)]
internal struct RHeader { public uint Kind, Sequence, KeyId, NextKey; public ushort ToNextKey; }
[StructLayout(LayoutKind.Sequential)]
internal struct RScope { public ulong Source; public uint KeyId; public ulong Generation; }
[StructLayout(LayoutKind.Sequential)]
internal struct RSecurity { public uint KeyId, Encryption, Signature; public byte Plain; public Span Key; }
[StructLayout(LayoutKind.Sequential)]
internal struct RLimits { public nuint Datagram, Payloads, Apdu; }
[StructLayout(LayoutKind.Sequential)]
internal struct RPolicy { public uint PayloadLength, HmacLength; public RLimits Limits; }
[StructLayout(LayoutKind.Sequential)]
internal struct RPayload { public uint Kind; public byte Simulation; public ushort AppId; public Span Apdu; }
[StructLayout(LayoutKind.Sequential)]
internal struct RLayout { public nuint SenderBytes, SenderAlignment, ReceiverBytes, ReceiverAlignment; }
[StructLayout(LayoutKind.Sequential)]
internal struct RPrefix { public byte A, B, C, D, E, F, G, H;
    internal static RPrefix From(byte[] value) {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length != 8) throw new ArgumentException("Nonce prefix must contain exactly 8 bytes.");
        return new() { A=value[0], B=value[1], C=value[2], D=value[3], E=value[4], F=value[5], G=value[6], H=value[7] };
    }
}
[StructLayout(LayoutKind.Sequential)]
internal struct RSenderConfig { public uint Abi; public RHeader Header; public RSecurity Security;
    public RPolicy Policy; public RPrefix Prefix; public IntPtr Packet; public nuint Capacity; }
[StructLayout(LayoutKind.Sequential)]
internal struct RReceiverConfig { public uint Abi, Kind; public RScope Scope; public RSecurity Security; public RPolicy Policy; }
[StructLayout(LayoutKind.Sequential)]
internal struct REpoch { public RHeader Header; public RSecurity Security; public RPrefix Prefix; }
[StructLayout(LayoutKind.Sequential)]
internal struct RSenderInfo { public nuint Pending; public byte HasNext; public uint Next; }
[StructLayout(LayoutKind.Sequential)]
internal struct RReceiverInfo { public RScope Scope; public byte HasHighest; public uint Highest; }
[StructLayout(LayoutKind.Sequential)]
internal struct RReplaySnapshot {
    public RScope Scope;
    public ulong Seen;
    public uint Highest, Kind, Version, Encryption, Signature, PayloadLength, Hmac256Length;
    public byte HasHighest;
}
[StructLayout(LayoutKind.Sequential)]
internal struct RReceive { public RScope Scope; public Span Packet; public IntPtr Workspace;
    public nuint Capacity; public IntPtr Consumer, Context; }
[StructLayout(LayoutKind.Sequential)]
internal struct RPoll { public RScope Scope; public IntPtr Packet; public nuint PacketCapacity;
    public IntPtr Workspace; public nuint WorkspaceCapacity; public IntPtr Read, ReadContext, Consumer, ConsumerContext; }

internal static class RMemory {
    internal static void Clear(IntPtr pointer, int length) {
        if (pointer == IntPtr.Zero) return;
        byte[] zeros = new byte[Math.Min(length, 1024)];
        for (int offset = 0; offset < length; offset += zeros.Length)
            Marshal.Copy(zeros, 0, IntPtr.Add(pointer, offset), Math.Min(zeros.Length, length-offset));
    }
    internal static byte[] Copy(IntPtr pointer, nuint length) {
        var value = new byte[checked((int)length)];
        if (value.Length != 0) Marshal.Copy(pointer, value, 0, value.Length);
        return value;
    }
}
internal sealed class RKey : IDisposable {
    internal RSecurity Native;
    internal RKey(RSessionSecurity security, byte[] bytes) {
        Native = new() { KeyId=security.KeyId, Encryption=security.Encryption,
            Signature=security.Signature, Plain=(byte)(security.AllowUnprotected ? 1 : 0) };
        if (bytes.Length == 0) return;
        Native.Key = new() { Data=Marshal.AllocHGlobal(bytes.Length), Length=(nuint)bytes.Length };
        Marshal.Copy(bytes, 0, Native.Key.Data, bytes.Length);
    }
    public void Dispose() {
        if (Native.Key.Data == IntPtr.Zero) return;
        RMemory.Clear(Native.Key.Data, checked((int)Native.Key.Length));
        Marshal.FreeHGlobal(Native.Key.Data); Native.Key = default;
    }
}
internal sealed class RSessionHandle : SafeHandleZeroOrMinusOneIsInvalid {
    private IntPtr allocation;
    private readonly int allocationLength, packetLength;
    internal readonly nuint Size;
    internal readonly bool Sender;
    internal readonly IntPtr Packet;
    internal RKey Key;
    internal bool Live;
    internal RSessionHandle(bool sender, RKey key, int capacity) : base(true) {
        Sender = sender; Key = key; packetLength = capacity;
        RSession.Check(RNative.Layout(out var layout));
        Size = sender ? layout.SenderBytes : layout.ReceiverBytes;
        nuint alignment = sender ? layout.SenderAlignment : layout.ReceiverAlignment;
        if (Size == 0 || Size > 1048576 || alignment == 0 || alignment > 4096 || (alignment & (alignment-1)) != 0)
            throw new NotSupportedException("Unsupported native routed-session layout.");
        allocationLength = checked((int)(Size + alignment - 1));
        allocation = Marshal.AllocHGlobal(allocationLength);
        RMemory.Clear(allocation, allocationLength);
        SetHandle((IntPtr)(((nuint)allocation + alignment - 1) & ~(alignment-1)));
        try {
            if (capacity > 0) { Packet = Marshal.AllocHGlobal(capacity); RMemory.Clear(Packet, capacity); }
        } catch { Dispose(); throw; }
    }
    protected override bool ReleaseHandle() {
        // Never release retained buffers before ending the original native borrows.
        if (Live && (Sender ? RNative.SenderDeinit(handle, Size) : RNative.ReceiverDeinit(handle, Size)) != 0) return false;
        Live = false;
        Key.Dispose();
        if (Packet != IntPtr.Zero) { RMemory.Clear(Packet, packetLength); Marshal.FreeHGlobal(Packet); }
        RMemory.Clear(allocation, allocationLength); Marshal.FreeHGlobal(allocation); allocation = IntPtr.Zero;
        return true;
    }
}
internal static class RNative {
    private const string Library = "openiec61850_ffi";
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate nint Transmit(IntPtr context, IntPtr packet, nuint length);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate nint ReadDatagram(IntPtr context, IntPtr packet, nuint capacity);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int ReserveEpoch(IntPtr context, IntPtr output);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate byte Consumer(IntPtr context, IntPtr header, IntPtr payloads, nuint count);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate byte CheckpointConsumer(IntPtr context, IntPtr header, IntPtr payloads, nuint count, IntPtr snapshot);
    [DllImport(Library, EntryPoint="openiec61850_r_session_layout", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Layout(out RLayout layout);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_init", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderInit(RSessionHandle arena, nuint length, RSenderConfig config);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_init_version", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderInitVersion(RSessionHandle arena, nuint length, RSenderConfig config, uint protocolVersion);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_init_reserved", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderInitReserved(RSessionHandle arena, nuint length, RSenderConfig config,
        ReserveEpoch reserve, IntPtr context, out byte ready);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_init", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverInit(RSessionHandle arena, nuint length, RReceiverConfig config);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_init_version", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverInitVersion(RSessionHandle arena, nuint length, RReceiverConfig config, uint protocolVersion);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_deinit", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderDeinit(IntPtr arena, nuint length);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_deinit", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverDeinit(IntPtr arena, nuint length);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_prepare", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Prepare(RSessionHandle arena, nuint length, [In] RPayload[] payloads, nuint count,
        IntPtr scratch, nuint capacity, out nuint written);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_flush", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Flush(RSessionHandle arena, nuint length, Transmit callback, IntPtr context, out byte sent);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_discard", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Discard(RSessionHandle arena, nuint length);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_info", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderInfo(RSessionHandle arena, nuint length, out RSenderInfo info);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_info", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverInfo(RSessionHandle arena, nuint length, out RReceiverInfo info);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_rekey", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderRekey(RSessionHandle arena, nuint length, REpoch epoch);
    [DllImport(Library, EntryPoint="openiec61850_r_session_sender_rekey_reserved", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int SenderRekeyReserved(RSessionHandle arena, nuint length, REpoch epoch,
        ReserveEpoch reserve, IntPtr context, out byte ready);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_rekey", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverRekey(RSessionHandle arena, nuint length, RScope scope, RSecurity security);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_receive", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Receive(RSessionHandle arena, nuint length, RReceive request);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_receive_checkpointed", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiveCheckpointed(RSessionHandle arena, nuint length, RReceive request);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_snapshot", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverSnapshot(RSessionHandle arena, nuint length, out RReplaySnapshot snapshot);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_restore", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverRestore(RSessionHandle arena, nuint length, RReplaySnapshot snapshot);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_restore_at_least", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ReceiverRestoreAtLeast(RSessionHandle arena, nuint length, RReplaySnapshot snapshot, RReplaySnapshot floor);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_poll", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Poll(RSessionHandle arena, nuint length, RPoll request, out byte received);
    [DllImport(Library, EntryPoint="openiec61850_r_session_receiver_poll_checkpointed", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int PollCheckpointed(RSessionHandle arena, nuint length, RPoll request, out byte received);
    [DllImport(Library, EntryPoint="openiec61850_r_session_validate_pinned_receiver", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int ValidatePinnedReceiver(uint version, uint encryption, uint signature, byte allowUnprotected, RPolicy policy);
}
