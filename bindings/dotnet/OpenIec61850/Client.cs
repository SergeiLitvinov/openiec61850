using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace OpenIec61850;

/// <summary>Explicitly loaded experimental ABI-1 library. Native lifetime is process-long.</summary>
public static class Runtime {
    private static readonly object Gate = new();
    private static IntPtr module;
    private static string? selected;
    static Runtime() {
        NativeLibrary.SetDllImportResolver(typeof(Runtime).Assembly, (name, _, _) =>
            name == "openiec61850_ffi" && module != IntPtr.Zero
            ? module : throw new DllNotFoundException("Call Runtime.Load with an explicit native path first."));
    }
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint AbiVersion();

    public static void Load(string path) {
        lock (Gate) {
            string absolute = Path.GetFullPath(path);
            if (module != IntPtr.Zero) {
                if (selected != absolute) throw new InvalidOperationException("A different library is already loaded.");
                return;
            }
            var candidate = NativeLibrary.Load(absolute);
            try {
                var version = NativeLibrary.GetExport(candidate, "openiec61850_abi_version");
                if (Marshal.GetDelegateForFunctionPointer<AbiVersion>(version)() != 1)
                    throw new NotSupportedException("Unsupported native ABI.");
                // Check the base client binding before publishing the process-wide module.
                foreach (var method in typeof(Native).GetMethods(BindingFlags.NonPublic | BindingFlags.Static)) {
                    if (method.GetCustomAttribute<DllImportAttribute>() is { EntryPoint: string entry })
                        NativeLibrary.GetExport(candidate, entry);
                }
            } catch {
                NativeLibrary.Free(candidate);
                throw;
            }
            selected = absolute;
            module = candidate;
        }
    }
    internal static void RequireLoaded() {
        lock (Gate) { if (module == IntPtr.Zero) throw new InvalidOperationException("Native library not loaded."); }
    }
}
[StructLayout(LayoutKind.Sequential)]
internal struct Span { public IntPtr Data; public nuint Length; }
internal sealed class Buffer : IDisposable {
    internal Span Span;
    internal Buffer(byte[] bytes) {
        Span = new Span { Data = Marshal.AllocHGlobal(Math.Max(1, bytes.Length)), Length = (nuint)bytes.Length };
        Marshal.Copy(bytes, 0, Span.Data, bytes.Length);
    }
    internal Buffer(string text) : this(Encoding.UTF8.GetBytes(text)) {}
    public void Dispose() { if (Span.Data != IntPtr.Zero) { Marshal.FreeHGlobal(Span.Data); Span.Data = IntPtr.Zero; } }
}
internal sealed class ClientHandle : SafeHandleZeroOrMinusOneIsInvalid {
    public ClientHandle() : base(true) {}
    protected override bool ReleaseHandle() { Native.Destroy(handle); return true; }
}
/// <summary>Permanent cancellation flag; Request may run concurrently with a client operation.
/// SafeHandle keeps the token alive while native calls use it.</summary>
public sealed class Cancellation : SafeHandleZeroOrMinusOneIsInvalid {
    public Cancellation() : base(true) {
        Runtime.RequireLoaded();
        Client.Check(Native.CreateCancellation(out IntPtr value));
        SetHandle(value);
    }
    public void Request() { Client.Check(Native.RequestCancellation(this)); }
    protected override bool ReleaseHandle() { Native.DestroyCancellation(handle); return true; }
}
[StructLayout(LayoutKind.Sequential)]
internal struct NativeClientError {
    internal uint Kind, Category;
    internal long Code;
    internal uint Flags;
    internal long AdditionalCode;
    internal uint ModifierPosition;
}
public sealed class IecException : Exception {
    /// <summary>Retained native failure kind for an established IED operation.</summary>
    public uint? ClientErrorKind { get; }
    internal IecException(int status, uint kind) : this(status) { ClientErrorKind = kind; }
    public int Status { get; }
    public IecException(int status) : base($"IEC operation failed ({status}); no automatic replay. Remote mutation may be uncertain.") { Status = status; }
}
/// <summary>Owned unsecured numeric-address client. No workers, reconnects or automatic replay.
/// Dispose disconnects without protocol writes; call Close explicitly for orderly release.</summary>
public sealed class Client : IDisposable {
    private readonly ClientHandle handle;
    private readonly object gate = new();
    private bool disposed;
    private bool active;
    internal static void Check(int status) { if (status != 0) throw new IecException(status); }
    public Client(string numericAddress, uint timeoutMs = 5000, Cancellation? cancellation = null) {
        Runtime.RequireLoaded();
        using var address = new Buffer(numericAddress);
        var token = cancellation ?? new Cancellation();
        try { Check(Native.Connect(address.Span, timeoutMs, token, out handle)); }
        finally { if (cancellation is null) token.Dispose(); }
    }
    private T Exclusive<T>(Func<T> action) {
        // Fail rather than waiting on another operation. No callback may reenter this client.
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("Client busy.");
        try {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (active) throw new InvalidOperationException("Reentrant client call.");
            active = true;
            try { return action(); } finally { active = false; }
        } finally { Monitor.Exit(gate); }
    }
    private void CheckOperation(int status) {
        if ((status == 7 || status == 8) && Native.Error(handle, out var error) == 0)
            throw new IecException(status, error.Kind);
        Check(status);
    }
    private byte[] Result(nuint maximum) {
        int status = Native.Result(handle, IntPtr.Zero, 0, out nuint size);
        if (status != 0 && status != Native.BufferTooSmall) CheckOperation(status);
        if (size > maximum || size > int.MaxValue) throw new InvalidOperationException("Result exceeds configured bound.");
        IntPtr buffer = Marshal.AllocHGlobal(Math.Max(1, (int)size));
        try {
            CheckOperation(Native.Result(handle, buffer, size, out nuint actual));
            if (actual != size) throw new InvalidOperationException("Retained result length changed during copy.");
            var result = new byte[checked((int)actual)];
            Marshal.Copy(buffer, result, 0, result.Length);
            return result;
        } finally { Marshal.FreeHGlobal(buffer); }
    }
    public byte[] Read(string reference, string fc, uint timeoutMs = 5000) => Exclusive(() => {
        using var name = new Buffer(reference); using var constraint = new Buffer(fc);
        CheckOperation(Native.Read(handle, name.Span, constraint.Span, timeoutMs)); return Result(65000);
    });
    public void Write(string reference, string fc, byte[] data, uint timeoutMs = 5000) => Exclusive(() => {
        using var name = new Buffer(reference); using var constraint = new Buffer(fc); using var value = new Buffer(data);
        CheckOperation(Native.Write(handle, name.Span, constraint.Span, value.Span, timeoutMs)); return 0;
    });
    public byte[] Download(string name, nuint maximumBytes = 16777216, uint timeoutMs = 5000) => Exclusive(() => {
        using var path = new Buffer(name);
        CheckOperation(Native.Download(handle, path.Span, maximumBytes, timeoutMs)); return Result(maximumBytes);
    });
    public void Upload(string name, byte[] content, uint timeoutMs = 5000) => Exclusive(() => {
        using var path = new Buffer(name); using var data = new Buffer(content);
        CheckOperation(Native.Upload(handle, path.Span, data.Span, timeoutMs)); return 0;
    });
    public void DeleteFile(string name, uint timeoutMs = 5000) => Exclusive(() => {
        using var path = new Buffer(name); CheckOperation(Native.Delete(handle, path.Span, timeoutMs)); return 0;
    });
    public void SettingCommand(string name, uint action, uint group = 0, uint timeoutMs = 5000) => Exclusive(() => {
        using var path = new Buffer(name);
        CheckOperation(Native.SettingCommand(handle, path.Span, action, group, timeoutMs)); return 0;
    });
    public void Close(uint timeoutMs = 5000) => Exclusive(() => { CheckOperation(Native.Close(handle, timeoutMs)); return 0; });
    public void Dispose() {
        if (!Monitor.TryEnter(gate)) throw new InvalidOperationException("Cancel and join the operation before disposing.");
        try { if (active) throw new InvalidOperationException("Cannot dispose a reentrant client."); if (!disposed) { disposed = true; handle.Dispose(); } } finally { Monitor.Exit(gate); }
    }
}
internal static class Native {
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_error", CallingConvention=CallingConvention.Cdecl)]
    internal static extern int Error(ClientHandle client, out NativeClientError error);
    internal const int BufferTooSmall = 5;
    private const string Lib = "openiec61850_ffi";
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_connect_unsecured_cancellable", CallingConvention=CallingConvention.Cdecl)] internal static extern int Connect(Span address,uint timeout,Cancellation token,out ClientHandle client);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_destroy", CallingConvention=CallingConvention.Cdecl)] internal static extern void Destroy(IntPtr client);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_read", CallingConvention=CallingConvention.Cdecl)] internal static extern int Read(ClientHandle client,Span name,Span fc,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_write", CallingConvention=CallingConvention.Cdecl)] internal static extern int Write(ClientHandle client,Span name,Span fc,Span value,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_result", CallingConvention=CallingConvention.Cdecl)] internal static extern int Result(ClientHandle client,IntPtr buffer,nuint capacity,out nuint required);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_close", CallingConvention=CallingConvention.Cdecl)] internal static extern int Close(ClientHandle client,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_download", CallingConvention=CallingConvention.Cdecl)] internal static extern int Download(ClientHandle client,Span path,nuint maximum,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_upload", CallingConvention=CallingConvention.Cdecl)] internal static extern int Upload(ClientHandle client,Span path,Span data,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_delete_file", CallingConvention=CallingConvention.Cdecl)] internal static extern int Delete(ClientHandle client,Span path,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_ied_client_setting_group_command", CallingConvention=CallingConvention.Cdecl)] internal static extern int SettingCommand(ClientHandle client,Span path,uint action,uint group,uint timeout);
    [DllImport(Lib, EntryPoint="openiec61850_cancellation_create", CallingConvention=CallingConvention.Cdecl)] internal static extern int CreateCancellation(out IntPtr token);
    [DllImport(Lib, EntryPoint="openiec61850_cancellation_request", CallingConvention=CallingConvention.Cdecl)] internal static extern int RequestCancellation(Cancellation token);
    [DllImport(Lib, EntryPoint="openiec61850_cancellation_destroy", CallingConvention=CallingConvention.Cdecl)] internal static extern void DestroyCancellation(IntPtr token);
}
