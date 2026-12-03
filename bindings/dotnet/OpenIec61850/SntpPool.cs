using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenIec61850;

/// <summary>One independent peer. Clocks and cancellation of source zero serve the whole
/// pool; other clock delegates are retained but never invoked. No callback reentry.</summary>
public sealed record SntpSource(SntpCallbacks Callbacks, uint ProtocolVersion = 4,
    ulong MinimumIntervalMilliseconds = 15000, nuint MaximumRejectedPackets = 16,
    uint MaximumDelayMilliseconds = 60000, uint MaximumOffsetSeconds = 86400);
public sealed record SntpPoolOutcome(SntpOutcome Query, nuint? Source, nuint Agreeing,
    ulong ReceivedMilliseconds, ulong DistanceQ32, ulong PeerDeadlineMilliseconds,
    uint Action, uint SelectionError, bool Running);
public sealed class SntpPoolCallbackException : Exception {
    public SntpPoolOutcome? Outcome { get; }
    internal SntpPoolCallbackException(Exception cause, SntpPoolOutcome? outcome = null)
        : base("SNTP pool callback failed; round retired.", cause) { Outcome = outcome; }
}
[StructLayout(LayoutKind.Sequential)]
internal struct SntpPoolSourceNative {
    public SntpConfigNative Config;
    public SntpDriverNative Driver;
    public uint Version, Reserved;
}
[StructLayout(LayoutKind.Sequential)]
internal struct SntpPoolConfigNative {
    public uint AbiVersion, OscillatorPpm;
    public nuint MinimumAgree;
    public ulong MaximumAge, MaximumDistance, Timeout;
}
[StructLayout(LayoutKind.Sequential)]
internal struct SntpPoolResultNative {
    public SntpResultNative Query;
    public nuint Source, Agreeing;
    public ulong Received, Distance, PeerDeadline;
    public uint Action, SelectionError;
    public byte Running, Reserved1;
    public ushort Reserved2;
    public uint Reserved3;
    public SntpPoolOutcome Copy(int status) => new(Query.Copy(status), Source == nuint.MaxValue ? null : Source,
        Agreeing, Received, Distance, PeerDeadline, Action, SelectionError, Running != 0);
}
internal sealed class SntpPoolHandle : SafeHandleZeroOrMinusOneIsInvalid {
    private readonly SntpDriverState[] states;
    internal SntpPoolHandle(IntPtr value, SntpDriverState[] states) : base(true) { this.states = states; SetHandle(value); }
    protected override bool ReleaseHandle() { SntpPoolNative.Destroy(handle); GC.KeepAlive(states); return true; }
}
/// <summary>Hosted native source collection/selection; all callback ownership transfers
/// together on successful creation. No managed protocol/selection implementation or worker.</summary>
public sealed class SntpPool : IDisposable {
    private readonly SntpDriverState[] states;
    private readonly SntpPoolHandle handle;
    private readonly object gate = new();
    private bool active;
    public SntpPool(IEnumerable<SntpSource> sources, nuint minimumAgree,
        ulong maximumAgeMilliseconds, ulong maximumDistanceQ32, uint oscillatorPpm = 15,
        ulong timeoutMilliseconds = 1000) {
        Runtime.RequireLoaded();
        ArgumentNullException.ThrowIfNull(sources);
        var values = sources.ToArray();
        if (values.Length == 0) throw new ArgumentException("Sources must not be empty.", nameof(sources));
        foreach (var source in values) {
            ArgumentNullException.ThrowIfNull(source);
            if (source.ProtocolVersion is not (3 or 4)) throw new ArgumentOutOfRangeException(nameof(sources));
            ArgumentNullException.ThrowIfNull(source.Callbacks);
        }
        states = new SntpDriverState[values.Length];
        states[0] = new(values[0].Callbacks);
        for (int i = 1; i < values.Length; i++)
            states[i] = new(values[i].Callbacks, states[0]);
        var records = values.Select((s, i) => new SntpPoolSourceNative {
            Config = new() { AbiVersion = 1, MinimumInterval = s.MinimumIntervalMilliseconds,
                MaximumRejected = s.MaximumRejectedPackets, MaximumDelay = s.MaximumDelayMilliseconds,
                MaximumOffset = s.MaximumOffsetSeconds }, Driver = states[i].Driver, Version = s.ProtocolVersion,
        }).ToArray();
        var config = new SntpPoolConfigNative { AbiVersion = 1, OscillatorPpm = oscillatorPpm,
            MinimumAgree = minimumAgree, MaximumAge = maximumAgeMilliseconds, MaximumDistance = maximumDistanceQ32,
            Timeout = timeoutMilliseconds };
        int status = SntpPoolNative.Create(config, records, (nuint)records.Length, out IntPtr value);
        if (status != 0) throw new IecException(status); // Native failure consumes no callback ownership.
        handle = new(value, states);
    }
    private SntpPoolOutcome Call(uint operation, ulong deadline = 0) {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("SNTP pool is busy.");
        try {
            if (active) throw new InvalidOperationException("SNTP pool callback reentry is forbidden.");
            ObjectDisposedException.ThrowIf(handle.IsClosed, this);
            active = true;
            try {
                foreach (var state in states) state.Failure = null;
                SntpPoolResultNative result;
                int status = operation switch {
                    0 => SntpPoolNative.Start(handle, deadline, out result),
                    1 => SntpPoolNative.Poll(handle, deadline, out result),
                    _ => SntpPoolNative.Stop(handle, out result)
                };
                var outcome = result.Copy(status);
                var failure = states.Select(s => s.Failure).FirstOrDefault(e => e is not null);
                if (failure is not null) {
                    SntpPoolNative.Stop(handle, out _);
                    throw new SntpPoolCallbackException(failure, outcome);
                }
                if (status != 0 && result.Query.Error == 0) throw new IecException(status);
                return outcome;
            } finally { active = false; }
        } finally { Monitor.Exit(gate); }
    }
    public SntpPoolOutcome Start(ulong deadlineMilliseconds) => Call(0, deadlineMilliseconds);
    public SntpPoolOutcome Poll(ulong deadlineMilliseconds) => Call(1, deadlineMilliseconds);
    public SntpPoolOutcome Stop() => Call(2);
    public void Dispose() {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("SNTP pool is busy.");
        try {
            if (active) throw new InvalidOperationException("SNTP pool callback reentry is forbidden.");
            if (handle.IsClosed) return;
            active = true;
            try {
                foreach (var state in states) state.Failure = null;
                handle.Dispose();
                var failure = states.Select(s => s.Failure).FirstOrDefault(e => e is not null);
                if (failure is not null) throw new SntpPoolCallbackException(failure);
            } finally { active = false; }
        } finally { Monitor.Exit(gate); }
    }
}
internal static class SntpPoolNative {
    private const string Library = "openiec61850_ffi";
    [DllImport(Library, EntryPoint="openiec61850_sntp_pool_create", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Create(SntpPoolConfigNative config, [In] SntpPoolSourceNative[] sources, nuint count, out IntPtr handle);
    [DllImport(Library, EntryPoint="openiec61850_sntp_pool_start", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Start(SntpPoolHandle handle, ulong deadline, out SntpPoolResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_pool_poll", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Poll(SntpPoolHandle handle, ulong deadline, out SntpPoolResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_pool_stop", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Stop(SntpPoolHandle handle, out SntpPoolResultNative result);
    [DllImport(Library, EntryPoint="openiec61850_sntp_pool_destroy", CallingConvention=CallingConvention.Cdecl)]
    internal static extern void Destroy(IntPtr handle);
}
