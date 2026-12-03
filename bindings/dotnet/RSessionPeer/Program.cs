using OpenIec61850;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

if (args.Length !=9) throw new ArgumentException("library direction protocol profile local-port remote-port fixtures count version");
string direction=args[1], protocol=args[2];
uint profile=uint.Parse(args[3]); int local=int.Parse(args[4]), remote=int.Parse(args[5]);
uint version=uint.Parse(args[8]);
if (direction is not ("send" or "receive") || protocol is not ("goose" or "sv") || args[7] !="2" ||
    version is not (1 or 2) ||
    (version ==1 ? direction !="receive" || profile is not (0 or 1 or 2 or 3 or 6 or 7 or 8) : profile is not (0 or 2 or 3 or 4 or 5 or 11)))
    throw new ArgumentException("Unsupported finite peer profile");
OpenIec61850.Runtime.Load(args[0]);
uint kind=protocol =="goose" ? 1U : 2U;
const uint keyId=0x01020304;
uint encryption=profile is 4 or 11 ? 1U : profile ==5 ? 2U : 0U;
uint signature=profile is 1 or 2 or 3 or 6 or 7 or 8 ? profile : profile ==11 ? 2U : 0U;
byte[] key=profile ==0 ? [] : Enumerable.Range(0, encryption ==1 ? 16 : 32).Select(i => (byte)i).ToArray();
using var security=new RSessionSecurity(keyId, key, encryption, signature, profile ==0);
bool pinnedPublisher=direction =="receive" && version ==2;
var policy=new RSessionPolicy(pinnedPublisher ? 2U : 1U, pinnedPublisher ? 1U : 0U, 2048, 2, 1800);
var scope=new RSessionScope(42, keyId, 1);
if (direction =="send") {
    const int operationFailed=8;
    string outcome;
    try { policy.ValidatePinnedReceiver(security); outcome="accepted"; }
    catch (RSessionException error) when (error.Status ==operationFailed && profile ==11) { outcome="refused"; }
    if ((outcome =="refused") !=(profile ==11)) throw new InvalidOperationException("Wrong profile admission");
    Console.WriteLine($"RSESSION-MANAGED PREFLIGHT dotnet {outcome} PASS");
    // The raw profile is still sent in the refusal row to reproduce the peer defect.
}
using var port=new UdpClient(new IPEndPoint(IPAddress.Loopback, local));
port.Connect(IPAddress.Loopback, remote); port.Client.ReceiveTimeout=5000;
Console.WriteLine("READY"); Console.Out.Flush();
if (direction =="send") {
    if (await Console.In.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(8)) !="GO") throw new InvalidOperationException("Missing send admission");
    int reservations=0;
    byte[] Reserve() {
        if (++reservations !=1) throw new InvalidOperationException("Unexpected repeated reservation");
        return Enumerable.Repeat((byte)7, 8).ToArray(); // Isolated RAM fixture, not durable storage.
    }
    using var sender=encryption !=0 ? RSessionSender.TryCreateReserved(new(kind, 0, keyId), security, Reserve, policy)
        ?? throw new InvalidOperationException("Missing reserved sender") :
        new RSessionSender(new(kind, 0, keyId), security, Enumerable.Repeat((byte)7, 8).ToArray(), policy);
    for (int count=0; count<2; count++) {
        var apdu=File.ReadAllBytes(Path.Combine(args[6], $"{protocol}-{count}.apdu"));
        sender.Prepare([new(kind, protocol =="goose" ? (ushort)0x1000 : (ushort)0x4000, apdu)]);
        if (!sender.Flush(packet => {
            if (port.Send(packet, packet.Length) !=packet.Length) throw new IOException("Partial UDP send");
            return true;
        })) throw new InvalidOperationException("Unexpected test backpressure");
        await Task.Delay(20);
    }
    if (sender.Info().NextSequence !=2 || sender.Info().PendingOctets !=0) throw new InvalidOperationException("Wrong sender lifecycle");
    if (encryption !=0) {
        if (reservations !=1) throw new InvalidOperationException("Missing source call");
        Console.WriteLine("RSESSION-MANAGED EPOCH dotnet reservations=1 PASS");
    }
} else {
    port.Client.Blocking=false;
    using var receiver=new RSessionReceiver(kind, scope, security, policy, version);
    for (uint count=0; count<2; count++) {
        var expected=version ==1 ? File.ReadAllBytes(Path.Combine(args[6], $"{protocol}-{count}.apdu")) : null;
        const int malformedInput=3, operationFailed=8;
        int[] refusals=version !=1 ? [] : signature ==0 ?
            [malformedInput, operationFailed, operationFailed, malformedInput] :
            [malformedInput, operationFailed, operationFailed, malformedInput, operationFailed, malformedInput];
        int refused=0;
        byte[]? packet=null;
        byte[]? Read(int _) {
            IPEndPoint source=new(IPAddress.Any, 0);
            try {
                var received=port.Receive(ref source);
                if (!source.Address.Equals(IPAddress.Loopback) || source.Port !=remote)
                    throw new InvalidOperationException("Wrong admitted source");
                return packet=received;
            } catch (SocketException error) when (error.SocketErrorCode ==SocketError.WouldBlock) {
                return null;
            }
        }
        bool Consume(RSessionMessage message) {
            if (refused !=refusals.Length) throw new InvalidOperationException("Invalid V1 datagram reached consumer");
            if (message.Header !=new RSessionHeader(kind, count, keyId) || message.Payloads.Count !=1 ||
                message.Payloads[0].Kind !=kind || message.Payloads[0].AppId !=(kind ==1 ? 0x1000 : 0x4000) ||
                message.Payloads[0].Apdu.Length ==0) throw new InvalidOperationException("Wrong authenticated metadata");
            if (expected is not null && !message.Payloads[0].Apdu.AsSpan().SequenceEqual(expected))
                throw new InvalidOperationException("V1 APDU differs from source fixture");
            return true;
        }
        var started=Stopwatch.StartNew();
        while (true) {
            try {
                if (receiver.Poll(Read, scope, Consume) is true) break;
            } catch (RSessionException error) when (refused <refusals.Length && error.Status ==refusals[refused]) {
                if (receiver.Info().Highest !=(count ==0 ? (uint?)null : count-1))
                    throw new InvalidOperationException("Invalid V1 packet advanced replay");
                refused++;
            }
            if (started.Elapsed >=TimeSpan.FromSeconds(4)) throw new TimeoutException("Missing admitted datagram");
            await Task.Delay(2);
        }
        try {
            receiver.Poll(_ => packet, scope, _ => throw new InvalidOperationException("Replay reached consumer"));
            throw new InvalidOperationException("Replay accepted");
        } catch (RSessionException) { }
    }
    if (receiver.Info().Highest !=1) throw new InvalidOperationException("Missing committed watermark");
    if (version ==1) Console.WriteLine($"RSESSION-MANAGED V1-REFUSALS dotnet packets={(signature ==0 ? 8 : 12)} PASS");
    Console.WriteLine("RSESSION-MANAGED POLL dotnet packets=2 replay=2 PASS");
}
Console.WriteLine($"RSESSION-MANAGED dotnet {direction} {protocol} {profile} packets=2 PASS");
