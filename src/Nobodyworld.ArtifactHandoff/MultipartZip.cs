using System.Buffers.Binary;
using System.Text;

namespace Nobodyworld.ArtifactHandoff;

// Inspect the bounded directory before ZipArchive allocates entries or opens a decoder.
// Every local record (including an optional descriptor) must occupy exactly its own range.
internal static class MultipartZip
{
    private const int MaxMetadata = 48 * 1024 * 1024;
    private const uint Local = 0x04034b50, Central = 0x02014b50, End = 0x06054b50;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    internal sealed record Record(string Name, ushort Flags, ushort Method, uint Crc, long Compressed, long Bytes, long Start);
    private static void Check(bool ok)
    {
        if (!ok) throw new HandoffException("MULTIPART_ZIP_STRUCTURE", 3);
    }
    private static ushort U16(ReadOnlySpan<byte> b, int i) => BinaryPrimitives.ReadUInt16LittleEndian(b[i..]);
    private static uint U32(ReadOnlySpan<byte> b, int i) => BinaryPrimitives.ReadUInt32LittleEndian(b[i..]);
    private static long U64(ReadOnlySpan<byte> b, int i)
    {
        ulong n = BinaryPrimitives.ReadUInt64LittleEndian(b[i..]);
        Check(n <= long.MaxValue);
        return (long)n;
    }
    private static byte[] Read(Stream stream, int size)
    {
        var bytes = new byte[size];
        stream.ReadExactly(bytes);
        return bytes;
    }

    internal static List<Record> Inspect(Stream input)
    {
        try { return ReadDirectory(input); }
        finally { input.Position = 0; }
    }

    private static List<Record> ReadDirectory(Stream s)
    {
        Check(s.Length >= 22 && s.Length <= MultipartPlanner.MaxTotalBytes + 2L * MaxMetadata);
        s.Position = s.Length - 22;
        var end = Read(s, 22);
        Check(U32(end, 0) == End && U16(end, 20) == 0 &&
            U16(end, 4) == 0 && U16(end, 6) == 0 && U16(end, 8) == U16(end, 10));
        long count = U16(end, 10), centralSize = U32(end, 12), centralStart = U32(end, 16);
        long centralEnd = s.Length - 22;
        if (centralEnd >= 20)
        {
            s.Position = centralEnd - 20;
            var locator = Read(s, 20);
            if (U32(locator, 0) == 0x07064b50)
            {
                Check(U32(locator, 4) == 0 && U32(locator, 16) == 1);
                long offset = U64(locator, 8);
                Check(offset == centralEnd - 76);
                s.Position = offset;
                var tail = Read(s, 56);
                Check(U32(tail, 0) == 0x06064b50 && U64(tail, 4) == 44 && U32(tail, 16) == 0 &&
                    U32(tail, 20) == 0 && U64(tail, 24) == U64(tail, 32));
                Check(count == ushort.MaxValue || count == U64(tail, 32));
                Check(centralSize == uint.MaxValue || centralSize == U64(tail, 40));
                Check(centralStart == uint.MaxValue || centralStart == U64(tail, 48));
                count = U64(tail, 32); centralSize = U64(tail, 40); centralStart = U64(tail, 48);
                centralEnd = offset;
            }
        }
        Check(count is > 0 and <= MultipartPlanner.MaxEntries && centralSize is > 0 and <= MaxMetadata &&
            centralEnd - centralSize == centralStart);
        s.Position = centralStart;
        var entries = new List<Record>((int)count);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long logical = 0;
        for (int i = 0; i < count; i++)
        {
            var h = Read(s, 46);
            Check(U32(h, 0) == Central && U16(h, 34) == 0 && U16(h, 32) == 0);
            ushort flags = U16(h, 8), method = U16(h, 10);
            Check(method is 0 or 8 && (flags & ~(method == 8 ? 0x080e : 0x0808)) == 0);
            uint attrs = U32(h, 38);
            uint mode = (attrs >> 16) & 0xf000;
            Check(mode is 0 or 0x8000 && (attrs & (0x10 | 0x40 | 0x400 | 0x08)) == 0);
            string name = Name(s, U16(h, 28), flags);
            Check(names.Add(name));
            long size = U32(h, 24), packed = U32(h, 20), offset = U32(h, 42);
            Extra(Read(s, U16(h, 30)), ref size, ref packed, ref offset);
            Check(s.Position <= centralEnd && size <= MultipartPlanner.MaxTotalBytes - logical &&
                packed <= centralStart && offset < centralStart && (method != 0 || size == packed));
            logical += size;
            entries.Add(new(name, flags, method, U32(h, 16), packed, size, offset));
        }
        Check(s.Position == centralEnd);
        var ordered = entries.OrderBy(e => e.Start).ToArray();
        Check(ordered[0].Start == 0);
        long metadata = 0;
        for (int i = 0; i < ordered.Length; i++)
        {
            var e = ordered[i];
            long limit = i + 1 < ordered.Length ? ordered[i + 1].Start : centralStart;
            s.Position = e.Start;
            var h = Read(s, 30);
            Check(U32(h, 0) == Local && U16(h, 6) == e.Flags && U16(h, 8) == e.Method &&
                Name(s, U16(h, 26), e.Flags) == e.Name);
            long size = U32(h, 22), packed = U32(h, 18), unused = 0;
            Extra(Read(s, U16(h, 28)), ref size, ref packed, ref unused);
            bool descriptor = (e.Flags & 8) != 0;
            Check((size == e.Bytes || (descriptor && size == 0)) &&
                (packed == e.Compressed || (descriptor && packed == 0)) &&
                (U32(h, 14) == e.Crc || (descriptor && U32(h, 14) == 0)));
            long left = limit - s.Position - e.Compressed;
            Check(left >= 0 && left <= 24);
            metadata += limit - e.Start - e.Compressed;
            Check(metadata <= MaxMetadata);
            if (!descriptor) { Check(left == 0); continue; }
            Check(left is 12 or 16 or 20 or 24);
            s.Position = limit - left;
            var d = Read(s, (int)left);
            int p = left is 16 or 24 ? 4 : 0;
            Check((p == 0 || U32(d, 0) == 0x08074b50) && U32(d, p) == e.Crc);
            Check(left - p == 12 ? U32(d, p + 4) == e.Compressed && U32(d, p + 8) == e.Bytes :
                U64(d, p + 4) == e.Compressed && U64(d, p + 12) == e.Bytes);
        }
        return entries;
    }

    private static string Name(Stream stream, int length, ushort flags)
    {
        Check(length is > 0 and <= 1024);
        byte[] b = Read(stream, length);
        Check((flags & 0x800) != 0 || b.All(c => c < 128));
        return Utf8.GetString(b);
    }

    private static void Extra(byte[] data, ref long size, ref long packed, ref long offset)
    {
        var seen = new HashSet<int>();
        for (int i = 0; i < data.Length;)
        {
            Check(data.Length - i >= 4);
            int tag = U16(data, i), length = U16(data, i + 2);
            i += 4;
            Check(length <= data.Length - i && seen.Add(tag) && tag is 1 or 0x5455 or 0x000a or 0x7875);
            int stop = i + length;
            if (tag == 1)
            {
                if (size == uint.MaxValue) { Check(stop - i >= 8); size = U64(data, i); i += 8; }
                if (packed == uint.MaxValue) { Check(stop - i >= 8); packed = U64(data, i); i += 8; }
                if (offset == uint.MaxValue) { Check(stop - i >= 8); offset = U64(data, i); i += 8; }
                Check(i == stop);
            }
            i = stop;
        }
    }
}
