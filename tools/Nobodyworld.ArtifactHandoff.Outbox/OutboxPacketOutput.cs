using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Nobodyworld.ArtifactHandoff.Outbox;

// Copies ONLY explicitly selected output from a verified Handoff evidence packet.
// No arbitrary ZIP members, scripts or neighboring files are read or executed.
public static class OutboxPacketOutput
{
    private const int MaxManifestBytes = 128 * 1024;
    private const int MaxTextBytes = 1024 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static string Read(OutboxItem item)
    {
        if (!item.FileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            throw new OutboxRefusal("OUTPUT_REQUIRES_EVIDENCE_PACKET");
        try
        {
            // Digest and content come from the SAME handle. FileShare.Read
            // keeps another ordinary Windows writer from replacing the bytes.
            using var file = new FileStream(item.FilePath, FileMode.Open,
                FileAccess.Read, FileShare.Read);
            if (file.Length != item.Bytes ||
                !string.Equals(Convert.ToHexString(SHA256.HashData(file)),
                    item.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new OutboxRefusal("DIGEST_MISMATCH");
            file.Position = 0;
            using var archive = new ZipArchive(file, ZipArchiveMode.Read);
            if (archive.Entries.Count is < 2 or > 40)
                throw new OutboxRefusal("PACKET_ENTRY_COUNT_INVALID");

            using var manifest = JsonDocument.Parse(ReadUnique(
                archive, "manifest.json", MaxManifestBytes));
            var root = manifest.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("SchemaVersion", out var version) ||
                version.ValueKind != JsonValueKind.Number || version.GetInt32() != 1 ||
                !Matches(root, "Kind", "CHAT_EVIDENCE_PACKET") ||
                !Matches(root, "SelectionPolicy", "EXPLICIT_FILES_ONLY_NO_RECURSION") ||
                !Matches(root, "ContextKey", item.ContextKey) ||
                !Matches(root, "ContextLabel", item.ContextLabel) ||
                !Matches(root, "OriginRepo", item.OriginRepo) ||
                !Matches(root, "RunId", item.RunId) ||
                !root.TryGetProperty("ExecutionEntries", out var declared) ||
                declared.ValueKind != JsonValueKind.Array)
                throw new OutboxRefusal("PACKET_CONTEXT_MISMATCH");

            var selected = new HashSet<string>(StringComparer.Ordinal);
            foreach (var value in declared.EnumerateArray())
            {
                if (value.ValueKind != JsonValueKind.String ||
                    value.GetString() is not { } name || !selected.Add(name))
                    throw new OutboxRefusal("PACKET_EXECUTION_LIST_INVALID");
            }
            bool hasOutput = selected.Contains("powershell/output.txt");
            bool hasError = selected.Contains("powershell/stderr.txt");
            if (!hasOutput && !hasError)
                throw new OutboxRefusal("NO_REVIEWED_OUTPUT");

            string output = hasOutput ? ReadUnique(archive, "powershell/output.txt",
                MaxTextBytes) : "";
            string error = hasError ? ReadUnique(archive, "powershell/stderr.txt",
                MaxTextBytes) : "";
            if (StrictUtf8.GetByteCount(output) + StrictUtf8.GetByteCount(error)
                > MaxTextBytes)
                throw new OutboxRefusal("OUTPUT_TOO_LARGE");
            if (output.Length == 0 && error.Length == 0)
                throw new OutboxRefusal("NO_REVIEWED_OUTPUT");
            return error.Length == 0 ? output :
                output.Length == 0 ? "STDERR:" + Environment.NewLine + error :
                output + Environment.NewLine + Environment.NewLine +
                    "STDERR:" + Environment.NewLine + error;
        }
        catch (Exception e) when (e is InvalidDataException or IOException or
                                  JsonException or DecoderFallbackException)
        {
            throw new OutboxRefusal("PACKET_OUTPUT_INVALID");
        }
    }

    private static bool Matches(JsonElement obj, string property, string? expected)
    {
        if (!obj.TryGetProperty(property, out var value)) return false;
        return expected is null ? value.ValueKind == JsonValueKind.Null :
            value.ValueKind == JsonValueKind.String &&
            string.Equals(value.GetString(), expected, StringComparison.Ordinal);
    }

    private static string ReadUnique(ZipArchive archive, string name, int maxBytes)
    {
        var matches = archive.Entries.Where(e =>
            string.Equals(e.FullName, name, StringComparison.Ordinal)).ToArray();
        if (matches.Length != 1 || matches[0].Length < 0 ||
            matches[0].Length > maxBytes)
            throw new OutboxRefusal("PACKET_MEMBER_INVALID");
        using var stream = matches[0].Open();
        byte[] bytes = new byte[checked((int)matches[0].Length)];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
            throw new OutboxRefusal("PACKET_MEMBER_INVALID");
        return StrictUtf8.GetString(bytes);
    }
}
