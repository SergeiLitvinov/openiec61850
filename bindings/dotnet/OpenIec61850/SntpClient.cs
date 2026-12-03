using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenIec61850;

/// <summary>Original datagram callbacks. Receive consumes one peer-filtered packet or
/// returns null for would-block; throw SntpTruncatedException for consumed truncation.
/// Transmit returns true only for a whole atomic send. Clocks keep one origin/peer for
/// the handle lifetime. No blocking, reentry or host clock adjustment.</summary>
public sealed record SntpCallbacks(Func<int, byte[]?> Receive, Func<byte[], bool> Transmit,
    Func<ulong> MonotonicMilliseconds, Func<ulong> NtpTimestamp,
    Func<bool>? IsCancelled = null, Action? Destroy = null);
public sealed class SntpTruncatedException : Exception { }
public sealed record SntpSample(ulong ReceiveTimestamp, ulong TransmitTimestamp,
    ulong DestinationTimestamp, long OffsetQ32, long DelayQ32, int RootDelayQ16,
    uint RootDispersionQ16, byte[] ReferenceId, byte Leap, byte Stratum);
/// <summary>Copied native operational status; sample is present only for event 6.
/// Nonzero native operational status is retained, not silently retried.</summary>
public sealed record SntpOutcome(int Status, uint State, uint Event, uint Error,
    uint ProtocolError, ulong NextAllowedMilliseconds, byte[] KissCode, SntpSample? Sample);
public sealed record SntpScheduleOutcome(SntpOutcome Query, uint Action, bool Running,
    ulong NextDueMilliseconds, ulong DeadlineMilliseconds);
[StructLayout(LayoutKind.Sequential)]
internal struct SntpScheduleResultNative {
    public SntpResultNative Query;
    public uint Action;
    public byte Running, ReservedByte;
    public ushort ReservedWord;
    public ulong NextDue, Deadline;
    public SntpScheduleOutcome Copy(int status) => new(Query.Copy(status), Action, Running != 0, NextDue, Deadline);
}
public sealed class SntpCallbackException : Exception {
    public SntpOutcome? Outcome { get; }
    internal SntpCallbackException(Exception cause, SntpOutcome? outcome = null)
        : base("SNTP driver callback failed; no automatic retry.", cause) { Outcome = outcome; }
}

[StructLayout(LayoutKind.Sequential)]
internal struct SntpConfigNative {
    public uint AbiVersion, Reserved;
    public ulong MinimumInterval;
    public nuint MaximumRejected;
    public uint MaximumDelay, MaximumOffset;
}
[StructLayout(LayoutKind.Sequential)]
internal struct SntpSampleNative {
    public ulong Receive, Transmit, Destination;
    public long Offset, Delay;
    public int RootDelay;
    public uint RootDispersion, ReferenceId;
    public byte Leap, Stratum;
    public ushort Reserved;
}
[StructLayout(LayoutKind.Sequential)]
internal struct SntpResultNative {
    public uint State, Event, Error, ProtocolError;
    public ulong NextAllowed;
    public uint KissCode, Reserved;
    public SntpSampleNative Sample;
    public SntpOutcome Copy(int status) {
        var sample = Sample;
        return new(status, State, Event, Error, ProtocolError, NextAllowed,
            BitConverter.GetBytes(KissCode), Event == 6 ? new SntpSample(sample.Receive,
                sample.Transmit, sample.Destination, sample.Offset, sample.Delay,
                sample.RootDelay, sample.RootDispersion, BitConverter.GetBytes(sample.ReferenceId),
                sample.Leap, sample.Stratum) : null);
    }
}
[StructLayout(LayoutKind.Sequential)]
internal struct SntpDriverNative {
    public IntPtr Context, Receive, Transmit, Monotonic, Timestamp, Cancelled, Destroy;
}
internal sealed class SntpDriverState {
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate nint Io(IntPtr context, IntPtr buffer, nuint length);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate ulong Clock(IntPtr context);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate byte Cancel(IntPtr context);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate void Drop(IntPtr context);
    // Root every delegate until SafeHandle destruction has returned.
    private readonly Io receive, transmit;
    private readonly Clock monotonic, timestamp;
    private readonly Cancel cancelled;
    private readonly Drop destroy;
    internal Exception? Failure;
    internal SntpDriverNative Driver;
    internal SntpDriverState(SntpCallbacks callbacks, SntpDriverState? sharedClock = null) {
        ArgumentNullException.ThrowIfNull(callbacks.Receive);
        ArgumentNullException.ThrowIfNull(callbacks.Transmit);
        ArgumentNullException.ThrowIfNull(callbacks.MonotonicMilliseconds);
        ArgumentNullException.ThrowIfNull(callbacks.NtpTimestamp);
        receive = (_, buffer, capacity) => {
            if (Failure is not null || sharedClock?.Failure is not null) return -3;
            try {
                int maximum = checked((int)capacity);
                var packet = callbacks.Receive(maximum);
                if (packet is null) return -1;
                if (packet.Length > maximum) return -2;
                if (packet.Length > 0) Marshal.Copy(packet, 0, buffer, packet.Length);
                return packet.Length;
            } catch (SntpTruncatedException) { return -2; }
            catch (Exception error) { Failure ??= error; return -3; }
        };
        transmit = (_, buffer, length) => {
            if (Failure is not null || sharedClock?.Failure is not null) return -3;
            try {
                var packet = new byte[checked((int)length)];
                if (packet.Length > 0) Marshal.Copy(buffer, packet, 0, packet.Length);
                return callbacks.Transmit(packet) ? packet.Length : -1;
            } catch (Exception error) { Failure ??= error; return -3; }
        };
        monotonic = _ => { try { return callbacks.MonotonicMilliseconds(); }
            catch (Exception error) { Failure ??= error; return 0; } };
        timestamp = _ => { try { return callbacks.NtpTimestamp(); }
            catch (Exception error) { Failure ??= error; return 0; } };
        cancelled = _ => { try { return (byte)((callbacks.IsCancelled?.Invoke() ?? false) ? 1 : 0); }
            catch (Exception error) { Failure ??= error; return 1; } };
        destroy = _ => { try { callbacks.Destroy?.Invoke(); }
            catch (Exception error) { Failure ??= error; } };
        Driver = new() { Receive = Marshal.GetFunctionPointerForDelegate(receive),
            Transmit = Marshal.GetFunctionPointerForDelegate(transmit),
            Monotonic = Marshal.GetFunctionPointerForDelegate(monotonic),
            Timestamp = Marshal.GetFunctionPointerForDelegate(timestamp),
            Cancelled = Marshal.GetFunctionPointerForDelegate(cancelled),
            Destroy = Marshal.GetFunctionPointerForDelegate(destroy) };
    }
}
internal sealed class SntpHandle : SafeHandleZeroOrMinusOneIsInvalid {
    private readonly SntpDriverState state;
    internal SntpHandle(IntPtr value, SntpDriverState state) : base(true) { this.state = state; SetHandle(value); }
    protected override bool ReleaseHandle() {
        SntpNative.Destroy(handle);
        GC.KeepAlive(state);
        return true;
    }
}
/// <summary>Owned polling SNTP client over immutable application callbacks. One call
/// performs at most one datagram send or receive. Uses absolute deadlines; no workers,
/// DNS, retries, reconnect, wall-clock update or socket ownership policy is installed.</summary>
public sealed class SntpClient : IDisposable {
    private readonly SntpDriverState state;
    private readonly SntpHandle handle;
    private readonly object gate = new();
    private bool active;
    public SntpClient(SntpCallbacks callbacks, ulong minimumIntervalMilliseconds = 15000,
        nuint maximumRejectedPackets = 16, uint maximumDelayMilliseconds = 60000,
        uint maximumOffsetSeconds = 86400) : this(4, callbacks, minimumIntervalMilliseconds,
            maximumRejectedPackets, maximumDelayMilliseconds, maximumOffsetSeconds) { }
    /// <summary>Create one explicit immutable basic unicast version; no automatic fallback.</summary>
    public static SntpClient WithProtocolVersion(uint protocolVersion, SntpCallbacks callbacks,
        ulong minimumIntervalMilliseconds = 15000, nuint maximumRejectedPackets = 16,
        uint maximumDelayMilliseconds = 60000, uint maximumOffsetSeconds = 86400)
        => new(protocolVersion, callbacks, minimumIntervalMilliseconds, maximumRejectedPackets,
            maximumDelayMilliseconds, maximumOffsetSeconds);
    private SntpClient(uint protocolVersion, SntpCallbacks callbacks, ulong minimumIntervalMilliseconds,
        nuint maximumRejectedPackets, uint maximumDelayMilliseconds, uint maximumOffsetSeconds) {
        Runtime.RequireLoaded();
        if (protocolVersion is not (3 or 4)) throw new ArgumentOutOfRangeException(nameof(protocolVersion));
        ArgumentNullException.ThrowIfNull(callbacks);
        state = new(callbacks);
        var config = new SntpConfigNative { AbiVersion = 1, MinimumInterval = minimumIntervalMilliseconds,
            MaximumRejected = maximumRejectedPackets, MaximumDelay = maximumDelayMilliseconds,
            MaximumOffset = maximumOffsetSeconds };
        IntPtr value;
        int status = protocolVersion == 4 ? SntpNative.Create(config, state.Driver, out value)
            : SntpNative.CreateWithVersion(config, state.Driver, protocolVersion, out value);
        if (status != 0) throw new IecException(status); // Failure does not consume driver ownership.
        handle = new(value, state);
    }
    private SntpOutcome Call(uint operation, ulong deadline = 0) {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("SNTP handle is busy.");
        try {
            if (active) throw new InvalidOperationException("SNTP callback reentry is forbidden.");
            ObjectDisposedException.ThrowIf(handle.IsClosed, this);
            active = true;
            try {
                state.Failure = null;
                SntpResultNative result;
                int status = operation switch {
                    0 => SntpNative.Begin(handle, deadline, out result),
                    1 => SntpNative.Poll(handle, deadline, out result),
                    _ => SntpNative.Cancel(handle, out result)
                };
                var outcome = result.Copy(status);
                if (state.Failure is not null) {
                    // Retire even a query admitted using a clock callback's fallback;
                    // native cancellation invokes no callbacks and preserves cooldown/KoD.
                    SntpNative.Cancel(handle, out _);
                    throw new SntpCallbackException(state.Failure, outcome);
                }
                if (status != 0 && result.Error == 0) throw new IecException(status);
                return outcome;
            } finally { active = false; }
        } finally { Monitor.Exit(gate); }
    }
    public SntpOutcome Begin(ulong deadlineMilliseconds) => Call(0, deadlineMilliseconds);
    public SntpOutcome Poll(ulong deadlineMilliseconds) => Call(1, deadlineMilliseconds);
    public SntpOutcome Cancel() => Call(2);
    private SntpScheduleOutcome ScheduleCall(uint operation, ulong period = 0, ulong timeout = 0, ulong firstDue = 0) {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("SNTP handle is busy.");
        try {
            if (active) throw new InvalidOperationException("SNTP callback reentry is forbidden.");
            ObjectDisposedException.ThrowIf(handle.IsClosed, this);
            active = true;
            try {
                state.Failure = null;
                SntpScheduleResultNative result;
                int status = operation switch {
                    0 => SntpNative.StartSchedule(handle, period, timeout, firstDue, out result),
                    1 => SntpNative.PollSchedule(handle, out result),
                    _ => SntpNative.StopSchedule(handle, out result)
                };
                var outcome = result.Copy(status);
                if (state.Failure is not null) {
                    SntpNative.Cancel(handle, out _);
                    throw new SntpCallbackException(state.Failure, outcome.Query);
                }
                if (status != 0 && result.Query.Error == 0) throw new IecException(status);
                return outcome;
            } finally { active = false; }
        } finally { Monitor.Exit(gate); }
    }
    public SntpScheduleOutcome StartSchedule(ulong periodMilliseconds, ulong timeoutMilliseconds, ulong firstDueMilliseconds = 0)
        => ScheduleCall(0, periodMilliseconds, timeoutMilliseconds, firstDueMilliseconds);
    public SntpScheduleOutcome PollSchedule() => ScheduleCall(1);
    public SntpScheduleOutcome StopSchedule() => ScheduleCall(2);
    public void Dispose() {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("SNTP handle is busy.");
        try {
            if (active) throw new InvalidOperationException("SNTP callback reentry is forbidden.");
            if (handle.IsClosed) return;
            active = true;
            try {
                state.Failure = null;
                handle.Dispose();
                if (state.Failure is not null) throw new SntpCallbackException(state.Failure);
            } finally { active = false; }
        } finally { Monitor.Exit(gate); }
    }
}
internal static class SntpNative {
    private const string Library = "openiec61850_ffi";
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_create", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Create(SntpConfigNative config, SntpDriverNative driver, out IntPtr handle);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_create_with_version", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int CreateWithVersion(SntpConfigNative config, SntpDriverNative driver, uint version, out IntPtr handle);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_begin", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Begin(SntpHandle handle, ulong deadline, out SntpResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_poll", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Poll(SntpHandle handle, ulong deadline, out SntpResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_cancel", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Cancel(SntpHandle handle, out SntpResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_destroy", CallingConvention=CallingConvention.Cdecl)]
    internal static extern void Destroy(IntPtr handle);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_start_schedule", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int StartSchedule(SntpHandle handle, ulong period, ulong timeout, ulong firstDue, out SntpScheduleResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_poll_schedule", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int PollSchedule(SntpHandle handle, out SntpScheduleResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_client_stop_schedule", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int StopSchedule(SntpHandle handle, out SntpScheduleResultNative result);

}
