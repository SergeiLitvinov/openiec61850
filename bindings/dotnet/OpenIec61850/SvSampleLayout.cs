using System.Runtime.InteropServices;

namespace OpenIec61850;

/// <summary>Explicit raw Sampled Values field codes.</summary>
public enum SvSampleType : byte {
    I8 = 1, I16 = 2, I32 = 3, I64 = 4, U8 = 5, U16 = 6, U32 = 7,
    F32 = 8, F64 = 9, Quality = 10, Utc = 11, U64 = 12, I24 = 13, U24 = 14,
}

/// <summary>Native raw SV codec for an explicit, immutable layout.</summary>
public sealed class SvSampleLayout {
    private static readonly byte[] Widths = [0, 1, 2, 4, 8, 1, 2, 4, 4, 8, 4, 8, 8, 3, 3];
    private readonly byte[] codes;

    public SvSampleLayout(IEnumerable<SvSampleType> fields) {
        ArgumentNullException.ThrowIfNull(fields);
        codes = fields.Take(1025).Select(field => (byte)field).ToArray();
        if (codes.Length is < 1 or > 1024 || codes.Any(code => code == 0 || code >= Widths.Length))
            throw new ArgumentException("SV requires 1 to 1024 supported fields.", nameof(fields));
        ByteLength = codes.Sum(code => (int)Widths[code]);
    }

    public int ByteLength { get; }

    /// <summary>Encode complete sample words. Signed values use sign-extended two's complement.
    /// Float and Quality words retain raw bits. UTC uses the most significant byte first.</summary>
    public byte[] Encode(ulong[] words) {
        Runtime.RequireLoaded();
        ArgumentNullException.ThrowIfNull(words);
        if (words.Length != codes.Length)
            throw new ArgumentException("SV value count differs from layout.", nameof(words));
        using var layout = new Buffer(codes);
        var output = new byte[ByteLength];
        Client.Check(EncodeNative(layout.Span, words, (nuint)words.Length, output, (nuint)output.Length));
        return output;
    }

    /// <summary>Decode one complete sample into words in declared field order.</summary>
    public ulong[] Decode(byte[] sample) {
        Runtime.RequireLoaded();
        ArgumentNullException.ThrowIfNull(sample);
        if (sample.Length != ByteLength)
            throw new ArgumentException("SV sample length differs from layout.", nameof(sample));
        using var layout = new Buffer(codes);
        using var packet = new Buffer(sample);
        var words = new ulong[codes.Length];
        Client.Check(DecodeNative(layout.Span, packet.Span, words, (nuint)words.Length));
        return words;
    }

    [DllImport("openiec61850_ffi", EntryPoint = "openiec61850_sv_sample_encode", CallingConvention = CallingConvention.Cdecl)]
    private static extern int EncodeNative(Span codes, [In] ulong[] words, nuint count,
        [Out] byte[] sample, nuint length);

    [DllImport("openiec61850_ffi", EntryPoint = "openiec61850_sv_sample_decode", CallingConvention = CallingConvention.Cdecl)]
    private static extern int DecodeNative(Span codes, Span sample, [Out] ulong[] words, nuint count);
}
