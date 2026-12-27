using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using static Nobodyworld.ArtifactHandoff.MultipartIO;

namespace Nobodyworld.ArtifactHandoff;

public sealed record MultipartExclusion(string Path, long Bytes, string Sha256);
public sealed record MultipartManifest(int SchemaVersion, string OriginRepo, string RunId, string ContextKey,
    string ContextLabel, IReadOnlyList<MultipartMember> Members, IReadOnlyList<MultipartExclusion>? Exclusions = null);
public sealed record MultipartInput(string Manifest, string ManifestSha256, string? FilesRoot, string? Archive,
    string? ArchiveSha256, long MaxPartBytes = MultipartPlanner.DefaultMaxPartBytes);

[SupportedOSPlatform("windows")]
internal sealed class MultipartSource : IDisposable
{
    private readonly FileStream manifest;
    private Folder? root;
    private FileStream? archiveStream;
    private ZipArchive? zip;
    private readonly Dictionary<string, ZipArchiveEntry> entries = new(StringComparer.Ordinal);
    private readonly string? filesRoot;
    internal MultipartPlan Plan { get; }

    internal MultipartSource(MultipartInput input, string? approval)
    {
        filesRoot = input.FilesRoot;
        bool archived = input.Archive != null;
        Require(archived == (filesRoot == null) && archived == (input.ArchiveSha256 != null),
            "MULTIPART_EXACT_SOURCE_REQUIRED");
        manifest = Open(input.Manifest);
        try
        {
            var data = ReadJson<MultipartManifest>(manifest, input.ManifestSha256, out _);
            Require(data.SchemaVersion == 1, "MULTIPART_MANIFEST_VERSION");
            var selection = new MultipartSelection(data.OriginRepo, data.RunId, data.ContextKey, data.ContextLabel,
                archived ? "archive" : "explicit-files", input.ArchiveSha256 ?? input.ManifestSha256,
                input.ManifestSha256, input.MaxPartBytes, data.Members);
            Plan = MultipartPlanner.Create(selection);
            if (approval != null) Plan = MultipartPlanner.RequireApproved(Plan, approval);
            var excluded = data.Exclusions ?? [];
            Require(excluded.Count + Plan.Selection.Members.Count <= MultipartPlanner.MaxMembers &&
                (archived || excluded.Count == 0), "MULTIPART_EXCLUSION_SET");
            Require(excluded.All(e => e != null), "MULTIPART_EXCLUSION_SET");
            var all = Plan.Selection.Members.Concat(excluded.Select(x =>
                new MultipartMember(x.Path, x.Bytes, x.Sha256, "excluded"))).ToArray();
            if (excluded.Count > 0)
                _ = MultipartPlanner.Create(selection with { Members = all, MaxPartBytes = MultipartPlanner.DefaultMaxPartBytes });
            if (archived)
            {
                archiveStream = Open(input.Archive!);
                Require(archiveStream.Length <= MultipartPlanner.MaxTotalBytes + 96L * 1024 * 1024,
                    "MULTIPART_ARCHIVE_SIZE");
                Require(Digest(archiveStream) == input.ArchiveSha256, "MULTIPART_ARCHIVE_DIGEST");
                var records = MultipartZip.Inspect(archiveStream);
                Require(records.Count == all.Length, "MULTIPART_SOURCE_COVERAGE");
                zip = new ZipArchive(archiveStream, ZipArchiveMode.Read, true, new UTF8Encoding(false, true));
                Require(zip.Entries.Count == records.Count, "MULTIPART_SOURCE_COVERAGE");
                for (int i = 0; i < records.Count; i++)
                {
                    var entry = zip.Entries[i];
                    var record = records[i];
                    Require(entry.FullName == record.Name && entry.Length == record.Bytes &&
                        entry.CompressedLength == record.Compressed && entry.Crc32 == record.Crc,
                        "MULTIPART_SOURCE_METADATA");
                    entries.Add(record.Name, entry);
                }
            }
            else root = new Folder(filesRoot!);
            foreach (var member in all)
            {
                using var source = OpenMember(member);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var actual = MultipartArchive.Transfer(source, Stream.Null, member.Bytes, hash);
                Require(source.ReadByte() == -1 && actual.Sha256 == member.Sha256, "MULTIPART_SOURCE_MEMBER_DIGEST");
                if (archived) Require(actual.Crc32 == entries[member.Path].Crc32, "MULTIPART_SOURCE_CRC");
            }
        }
        catch { Dispose(); throw; }
    }

    internal Stream OpenMember(MultipartMember member)
    {
        if (filesRoot != null)
        {
            var file = Open(Path.Combine(filesRoot, member.Path.Replace('/', '\\')));
            if (file.Length == member.Bytes) return file;
            file.Dispose();
            throw new HandoffException("MULTIPART_SOURCE_LENGTH", 3);
        }
        Require(entries.TryGetValue(member.Path, out var entry) && entry.Length == member.Bytes,
            "MULTIPART_SOURCE_COVERAGE");
        return entry!.Open();
    }

    public void Dispose()
    {
        zip?.Dispose();
        archiveStream?.Dispose();
        root?.Dispose();
        manifest.Dispose();
    }
}
