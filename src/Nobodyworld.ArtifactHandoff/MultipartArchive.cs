using System.Diagnostics.CodeAnalysis;
using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Nobodyworld.ArtifactHandoff;

public sealed record MultipartVerifiedEntry(int MemberIndex, string EntryName, long Offset,
    long Bytes, bool IsChunk, string Sha256);
public sealed record MultipartVerifiedPart(int Number, string Group, string FileName, long Bytes,
    string Sha256, IReadOnlyList<MultipartVerifiedEntry> Entries);
public sealed record MultipartIndex(int SchemaVersion, string Kind, string SelectionSha256,
    MultipartSelection Selection, IReadOnlyList<MultipartVerifiedPart> Parts, bool BrowserUploadVerified);

// Stream-level writer and independent readback. The host adapter MUST supply
// admitted stable sources and exclusive create-new destinations, maintain
// private staging/ownership and commit the verified set. These methods never
// open a path, enqueue a file, delete a partial, or interpret an upload.
public static class MultipartArchive
{
    private static readonly DateTimeOffset EntryTime = new(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly uint[] CrcTable = BuildCrcTable();

    public static MultipartIndex WriteAndVerify(MultipartPlan plan, string approvedSelectionSha256,
        Func<MultipartMember, Stream> openMember,
        Func<MultipartPart, Stream> createPart,
        Func<MultipartVerifiedPart, Stream> reopenPart)
    {
        // Use the exact canonical snapshot that passed the retained approval.
        plan = MultipartPlanner.RequireApproved(plan, approvedSelectionSha256);
        ArgumentNullException.ThrowIfNull(openMember);
        ArgumentNullException.ThrowIfNull(createPart);
        ArgumentNullException.ThrowIfNull(reopenPart);
        var results = new List<MultipartVerifiedPart>();
        using var member = new MemberCursor(plan.Selection.Members, openMember);
        foreach (var part in plan.Parts)
        {
            var entries = new List<MultipartVerifiedEntry>();
            using var destination = createPart(part);
            Require(destination.CanRead && destination.CanWrite && destination.CanSeek &&
                destination.Length == 0 && destination.Position == 0, "MULTIPART_DESTINATION_NOT_EMPTY");
            using (var zip = new ZipArchive(destination, ZipArchiveMode.Create, true, Encoding.UTF8))
            {
                foreach (var segment in part.Entries)
                {
                    member.Begin(segment);
                    var entry = zip.CreateEntry(segment.EntryName, CompressionLevel.NoCompression);
                    entry.LastWriteTime = EntryTime;
                    entry.ExternalAttributes = 0;
                    (string Sha256, uint Crc32) measured;
                    using (var output = entry.Open())
                        measured = Transfer(member.Source!, output, segment.Bytes, member.Hash!);
                    member.End(segment);
                    entries.Add(new MultipartVerifiedEntry(segment.MemberIndex, segment.EntryName,
                        segment.Offset, segment.Bytes, segment.IsChunk, measured.Sha256));
                }
            }
            destination.Flush();
            long length = destination.Length;
            Require(length > 0 && length <= plan.Selection.MaxPartBytes, "MULTIPART_ACTUAL_CAP_EXCEEDED");
            string digest = ReadArchiveDigest(destination, length);
            results.Add(new MultipartVerifiedPart(part.Number, part.Group, FileName(part.Number),
                length, digest, Array.AsReadOnly(entries.ToArray())));
        }
        member.AssertComplete();
        var index = new MultipartIndex(1, "CHAT_EVIDENCE_MULTIPART", plan.SelectionSha256,
            plan.Selection, Array.AsReadOnly(results.ToArray()), false);
        Verify(plan, approvedSelectionSha256, index, reopenPart);
        return index;
    }

    public static byte[] SerializeIndex(MultipartIndex index)
    {
        ArgumentNullException.ThrowIfNull(index);
        // One canonical UTF-8 representation, no BOM and no embedded self-hash.
        // Host must also verify the actual written index bytes and digest.
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(index);
        Require(bytes.LongLength <= index.Selection.MaxPartBytes, "MULTIPART_INDEX_CAP_EXCEEDED");
        return bytes;
    }

    public static void Verify(MultipartPlan plan, string approvedSelectionSha256, MultipartIndex index,
        Func<MultipartVerifiedPart, Stream> openPart, Func<MultipartMember, Stream>? createMember = null)
    {
        plan = MultipartPlanner.RequireApproved(plan, approvedSelectionSha256);
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(openPart);
        Require(index.SchemaVersion == 1 && index.Kind == "CHAT_EVIDENCE_MULTIPART" &&
            !index.BrowserUploadVerified && index.SelectionSha256 == plan.SelectionSha256 &&
            JsonSerializer.Serialize(index.Selection) == JsonSerializer.Serialize(plan.Selection) &&
            index.Parts is not null && index.Parts.Count == plan.Parts.Count, "MULTIPART_INDEX_MISMATCH");
        _ = SerializeIndex(index);
        using var member = new MemberCursor(plan.Selection.Members, null, createMember);
        for (int i = 0; i < plan.Parts.Count; i++)
        {
            var expected = plan.Parts[i];
            var actual = index.Parts![i];
            Require(actual is not null && actual.Number == expected.Number &&
                actual.Group == expected.Group && actual.FileName == FileName(expected.Number) &&
                actual.Bytes > 0 && actual.Bytes <= plan.Selection.MaxPartBytes &&
                actual.Entries is not null && actual.Entries.Count == expected.Entries.Count,
                "MULTIPART_PART_INDEX_MISMATCH");
            using var stream = openPart(actual!);
            Require(stream.CanRead && stream.CanSeek && stream.Length == actual!.Bytes,
                "MULTIPART_PART_LENGTH_MISMATCH");
            Require(ReadArchiveDigest(stream, actual.Bytes) == actual.Sha256, "MULTIPART_PART_DIGEST_MISMATCH");
            stream.Position = 0;
            using (var zip = new ZipArchive(stream, ZipArchiveMode.Read, true, Encoding.UTF8))
            {
                Require(zip.Entries.Count == expected.Entries.Count, "MULTIPART_ZIP_MEMBER_COUNT_MISMATCH");
                for (int j = 0; j < expected.Entries.Count; j++)
                {
                    var segment = expected.Entries[j];
                    var declared = actual.Entries![j];
                    var entry = zip.Entries[j];
                    Require(declared is not null && declared.MemberIndex == segment.MemberIndex &&
                        declared.EntryName == segment.EntryName && declared.Offset == segment.Offset &&
                        declared.Bytes == segment.Bytes && declared.IsChunk == segment.IsChunk,
                        "MULTIPART_ENTRY_INDEX_MISMATCH");
                    Require(entry.FullName == segment.EntryName && entry.Length == segment.Bytes &&
                        !entry.IsEncrypted && entry.ExternalAttributes == 0, "MULTIPART_ZIP_ENTRY_MISMATCH");
                    member.Begin(segment);
                    using var input = entry.Open();
                    var measured = Transfer(input, member.Destination ?? Stream.Null, segment.Bytes, member.Hash!);
                    Require(input.ReadByte() == -1, "MULTIPART_MEMBER_LONGER_THAN_DECLARED");
                    // .NET 10 does not automatically verify ZIP CRC on read.
                    Require(measured.Crc32 == entry.Crc32, "MULTIPART_ZIP_CRC_MISMATCH");
                    Require(measured.Sha256 == declared!.Sha256, "MULTIPART_ENTRY_DIGEST_MISMATCH");
                    member.End(segment);
                }
            }
            // Detect changed bytes between hash and ZIP readback, using the same
            // admitted handle. This is not authentication against all races.
            Require(ReadArchiveDigest(stream, actual.Bytes) == actual.Sha256, "MULTIPART_PART_CHANGED");
        }
        member.AssertComplete();
    }

    internal static string FileName(int number) => "part-" +
        number.ToString("D5", CultureInfo.InvariantCulture) + ".zip";

    private static string ReadArchiveDigest(Stream stream, long length)
    {
        Require(stream.Length == length, "MULTIPART_PART_LENGTH_MISMATCH");
        stream.Position = 0;
        // Bounded even for a concurrently growing underlying stream.
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(131072);
        try
        {
            long remaining = length;
            while (remaining > 0)
            {
                int read = stream.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
                Require(read > 0 && read <= remaining, "MULTIPART_PART_SHORT_READ");
                hash.AppendData(buffer, 0, read);
                remaining -= read;
            }
            Require(stream.ReadByte() == -1 && stream.Length == length, "MULTIPART_PART_CHANGED");
            return Hex(hash.GetHashAndReset());
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    // Read no more than the declared bytes (plus a separate EOF check at
    // member/entry completion). One fixed buffer; no whole payload in memory.
    internal static (string Sha256, uint Crc32) Transfer(Stream source, Stream destination,
        long count, IncrementalHash wholeMember)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(131072);
        uint crc = uint.MaxValue;
        try
        {
            long remaining = count;
            while (remaining > 0)
            {
                int read = source.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
                Require(read > 0 && read <= remaining, "MULTIPART_MEMBER_SHORT_READ");
                destination.Write(buffer, 0, read);
                hash.AppendData(buffer, 0, read);
                wholeMember.AppendData(buffer, 0, read);
                for (int i = 0; i < read; i++)
                    crc = CrcTable[(crc ^ buffer[i]) & 0xff] ^ (crc >> 8);
                remaining -= read;
            }
            return (Hex(hash.GetHashAndReset()), ~crc);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < table.Length; i++)
        {
            uint value = i;
            for (int bit = 0; bit < 8; bit++)
                value = (value & 1) == 0 ? value >> 1 : (value >> 1) ^ 0xedb88320u;
            table[i] = value;
        }
        return table;
    }

    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
    private static void Require([DoesNotReturnIf(false)] bool condition, string code)
    {
        if (!condition) throw new HandoffException(code, 3);
    }

    private sealed class MemberCursor(IReadOnlyList<MultipartMember> members,
        Func<MultipartMember, Stream>? openMember, Func<MultipartMember, Stream>? createMember = null) : IDisposable
    {
        private int next;
        private long offset;
        public Stream? Source { get; private set; }
        public Stream? Destination { get; private set; }
        public IncrementalHash? Hash { get; private set; }

        public void Begin(MultipartEntry entry)
        {
            Require(entry.MemberIndex == next && entry.Offset == offset, "MULTIPART_MEMBER_ORDER_MISMATCH");
            if (Hash is null)
            {
                Hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                Source = openMember?.Invoke(members[next]);
                Destination = createMember?.Invoke(members[next]);
                if (openMember is not null)
                    Require(Source is not null && Source.CanRead, "MULTIPART_MEMBER_STREAM_INVALID");
            }
        }

        public void End(MultipartEntry entry)
        {
            offset = checked(offset + entry.Bytes);
            var expected = members[next];
            Require(offset <= expected.Bytes, "MULTIPART_MEMBER_COVERAGE_MISMATCH");
            if (offset != expected.Bytes) return;
            if (Source is not null)
                Require(Source.ReadByte() == -1, "MULTIPART_MEMBER_LONGER_THAN_DECLARED");
            Require(Hex(Hash!.GetHashAndReset()) == expected.Sha256, "MULTIPART_MEMBER_DIGEST_MISMATCH");
            Dispose();
            offset = 0;
            next++;
        }

        public void AssertComplete() =>
            Require(next == members.Count && offset == 0 && Hash is null, "MULTIPART_MEMBER_COVERAGE_MISMATCH");

        public void Dispose()
        {
            try { Source?.Dispose(); }
            finally
            {
                Destination?.Dispose();
                Destination = null;
                Source = null;
                Hash?.Dispose();
                Hash = null;
            }
        }
    }
}
