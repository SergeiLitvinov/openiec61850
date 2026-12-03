using System.Runtime.InteropServices;
using OpenIec61850;

if (args.Length != 1) throw new ArgumentException("native-library");
if (Environment.GetEnvironmentVariable("OPENIEC61850_EXPECTED_ARCH") is { } expectedArchitecture) {
    var architecture = RuntimeInformation.ProcessArchitecture.ToString();
    Console.WriteLine($"{RuntimeInformation.FrameworkDescription} {architecture}");
    if (!string.Equals(architecture, expectedArchitecture, StringComparison.Ordinal))
        throw new InvalidOperationException($"Expected {expectedArchitecture} process, got {architecture}");
}
Runtime.Load(args[0]);
var spanType = typeof(SvSampleLayout).Assembly.GetType("OpenIec61850.Span", throwOnError: true)!;
if (Marshal.SizeOf(spanType) != 2 * IntPtr.Size
    || Marshal.OffsetOf(spanType, "Data") != IntPtr.Zero
    || Marshal.OffsetOf(spanType, "Length") != (IntPtr)IntPtr.Size)
    throw new Exception("Native byte span layout changed");
var layout = new SvSampleLayout([
    SvSampleType.I8, SvSampleType.I16, SvSampleType.I24, SvSampleType.I32, SvSampleType.I64,
    SvSampleType.U8, SvSampleType.U16, SvSampleType.U24, SvSampleType.U32, SvSampleType.U64,
    SvSampleType.F32, SvSampleType.F64, SvSampleType.Quality, SvSampleType.Utc,
]);
ulong[] words = [
    unchecked((ulong)-128L), unchecked((ulong)-32768L), unchecked((ulong)-8388608L),
    unchecked((ulong)int.MinValue), unchecked((ulong)long.MinValue),
    0xff, 0xffff, 0xffffff, 0xffffffff, ulong.MaxValue,
    0x7fc01234, 0x7ff8000012345678, 0xff008000, 0x0102030405060708,
];
byte[] wire = Convert.FromHexString(
    "808000800000800000008000000000000000" +
    "ffffffffffffffffffffffffffffffffffff" +
    "7fc012347ff8000012345678ff0080000102030405060708");
if (layout.ByteLength != wire.Length || !layout.Encode(words).SequenceEqual(wire)
    || !layout.Decode(wire).SequenceEqual(words)) throw new Exception("SV round trip changed bits");
try { layout.Decode(wire[..^1]); throw new Exception("Truncated SV sample accepted"); }
catch (ArgumentException) { }
words[7] = 1UL << 24;
try { layout.Encode(words); throw new Exception("Unsigned SV overflow accepted"); }
catch (IecException) { }
var maximum = new SvSampleLayout(Enumerable.Repeat(SvSampleType.U64, 1024));
var maximumWords = Enumerable.Repeat(0x0102030405060708UL, 1024).ToArray();
var maximumWire = Convert.FromHexString(string.Concat(Enumerable.Repeat("0102030405060708", 1024)));
if (maximum.ByteLength != 8192 || !maximum.Encode(maximumWords).SequenceEqual(maximumWire)
    || !maximum.Decode(maximumWire).SequenceEqual(maximumWords))
    throw new Exception("Maximum SV layout changed bits");
SvSampleType[] fields = [SvSampleType.I24, SvSampleType.U64, SvSampleType.Quality];
var shared = new SvSampleLayout(fields);
Array.Clear(fields);
Parallel.For(0, 128, new ParallelOptions { MaxDegreeOfParallelism = 4 }, index => {
    if (index % 16 == 0) GC.Collect();
    ulong[] values = [unchecked((ulong)(-index)), ulong.MaxValue - (uint)index, 0x80000000U | (uint)index];
    var expected = Convert.FromHexString($"{(unchecked((uint)(-index)) & 0xffffff):x6}{values[1]:x16}{values[2]:x8}");
    if (!shared.Encode(values).SequenceEqual(expected) || !shared.Decode(expected).SequenceEqual(values))
        throw new Exception("Concurrent SV calls changed sample bytes");
});
Console.WriteLine("SV sample codec passed");
