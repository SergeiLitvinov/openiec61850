using OpenIec61850;
using System.Net;
using System.Net.Sockets;
using System.Diagnostics;

if (args.Length == 7 && args[0] == "--loader") {
    void Refused(string candidate, Func<Exception, bool> expected) {
        try { Runtime.Load(candidate); }
        catch (Exception error) when (expected(error)) {
            try { using var premature = new Cancellation(); }
            catch (InvalidOperationException) { return; }
            throw new Exception("Refused candidate was published");
        }
        throw new Exception("Expected native library refusal");
    }
    Refused(args[1], e => e is DllNotFoundException);
    Refused(args[2], e => e is BadImageFormatException or DllNotFoundException);
    Refused(args[3], e => e is EntryPointNotFoundException);
    Refused(args[4], e => e is NotSupportedException);
    Refused(args[5], e => e is EntryPointNotFoundException);
    Parallel.For(0, 8, _ => { Runtime.Load(args[6]); using var token = new Cancellation(); token.Request(); });
    try { Runtime.Load(args[5]); throw new Exception("Replaced the active library"); }
    catch (InvalidOperationException) {}
    using var valid = new Cancellation();
    valid.Request();
    Console.WriteLine("PASS .NET installed loader");
    return;
}
if (args.Length == 3 && args[0] == "--held-read") {
    Runtime.Load(args[1]);
    using var cancellation = new Cancellation();
    using var busy = new Client(args[2], cancellation: cancellation);
    var pending = Task.Run(() => busy.Read("TestIEDLD0/LLN0.Mod.stVal", "ST", 10000));
    if (Console.ReadLine() != "held") throw new Exception("Missing server read barrier");
    void ExpectBusy(Action action) {
        try { action(); }
        catch (InvalidOperationException e) when (e is not ObjectDisposedException) { return; }
        throw new Exception("Busy operation accepted");
    }
    ExpectBusy(() => busy.Read("TestIEDLD0/LLN0.Mod.stVal", "ST"));
    ExpectBusy(busy.Dispose);
    cancellation.Request();
    try { await pending.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("Cancelled read succeeded"); }
    catch (IecException e) when (e.Status == 8 && e.ClientErrorKind == 4) {}
    return;
}
if (args.Length != 2) throw new ArgumentException("native-library numeric-address");
OpenIec61850.Runtime.Load(args[0]);
void Require(bool ok, string message) { if (!ok) throw new Exception(message); }
using (var client = new Client(args[1])) {
    Require(client.Read("TestIEDLD0/LLN0.Mod.stVal", "ST").SequenceEqual(new byte[] { 0x83, 1, 0 }), "Read");
    try { client.Read("TestIEDLD0/LLN0.Missing.stVal", "ST"); throw new Exception("Missing object accepted"); }
    catch (IecException error) { Require(error.Status == 7 && error.ClientErrorKind == 1, "Access failure details"); }
    foreach (int length in new[] { 0, 512, 65539 }) {
        byte[] bytes = Enumerable.Range(0, length).Select(i => (byte)(i % 251)).ToArray();
        string name = $"dotnet-{length}.bin";
        uint budget = length > 512 ? 20000u : 5000u;
        client.Upload(name, bytes, budget);
        byte[] retained = client.Download(name, (nuint)Math.Max(1, length), budget);
        if (length > 1) {
            try { client.Download(name, (nuint)(length - 1), budget); throw new Exception("Exceeded download limit"); }
            catch (IecException) {}
        }
        Array.Fill(bytes, (byte)255);
        client.DeleteFile(name);
        Require(retained.SequenceEqual(Enumerable.Range(0, length).Select(i => (byte)(i % 251))), $"Retained file {length}");
    }
    client.Close();
}
using (var token = new Cancellation()) {
    token.Request();
    try { using var rejected = new Client(args[1], cancellation: token); throw new Exception("Pre-cancelled connection succeeded"); }
    catch (IecException e) when (e.Status == 9) {}
}
using (var listener = new TcpListener(IPAddress.Loopback, 0)) {
    listener.Start();
    using var token = new Cancellation();
    var watch = Stopwatch.StartNew();
    Task operation = Task.Run(() => {
        try { using var rejected = new Client(listener.LocalEndpoint.ToString()!, 5000, token); throw new Exception("Silent peer associated"); }
        catch (IecException e) when (e.Status == 9) {}
    });
    using var peer = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(2));
    token.Request();
    await operation.WaitAsync(TimeSpan.FromSeconds(2));
    Require(watch.Elapsed < TimeSpan.FromSeconds(3), "Cancellation deadline");
}
using (var client = new Client(args[1])) {
    client.Dispose();
    try { client.Read("TestIEDLD0/LLN0.Mod.stVal", "ST"); throw new Exception("Disposed read succeeded"); }
    catch (ObjectDisposedException) {}
}
using (var token = new Cancellation())
using (var independent = new Client(args[1], cancellation: token)) {
    token.Dispose();
    token.Dispose();
    try { token.Request(); throw new Exception("Disposed token accepted"); }
    catch (ObjectDisposedException) {}
    Require(independent.Read("TestIEDLD0/LLN0.Mod.stVal", "ST").Length == 3, "Client lost token state");
}
GC.Collect();
GC.WaitForPendingFinalizers();
Console.WriteLine("PASS .NET: read, remote error, files 0/512/65539, pre-cancel, in-flight cancel, disposed handle");
