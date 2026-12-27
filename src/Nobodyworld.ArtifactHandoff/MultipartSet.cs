using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static Nobodyworld.ArtifactHandoff.MultipartIO;

namespace Nobodyworld.ArtifactHandoff;

public sealed record MultipartSetReceipt(string Status, string IndexPath, string IndexSha256, long IndexBytes,
    string SelectionSha256, int Members, int Parts, long PayloadBytes, long ArchiveBytes,
    long AdmissionMilliseconds, long PackagingMilliseconds, string BrowserUpload = "NOT_VERIFIED");

[SupportedOSPlatform("windows")]
public static class MultipartSet
{
    public const string IndexName = "multipart-index.json";

    public static MultipartPlan Preview(MultipartInput input)
    {
        using var source = new MultipartSource(input, null);
        return source.Plan;
    }

    public static MultipartSetReceipt Pack(MultipartInput input, string approvedSelection, string outputRoot)
    {
        var clock = Stopwatch.StartNew();
        using var source = new MultipartSource(input, approvedSelection);
        long admission = clock.ElapsedMilliseconds;
        var plan = source.Plan;
        using var parent = new Folder(outputRoot);
        string final = Path.Combine(outputRoot, "set-" + plan.SelectionSha256);
        using var mutex = new Mutex(false, @"Local\NW.ArtifactHandoff.Multipart." +
            Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(final.ToUpperInvariant()))));
        bool owns;
        try { owns = mutex.WaitOne(0); }
        catch (AbandonedMutexException) { owns = true; }
        Require(owns, "MULTIPART_SET_BUSY");
        try
        {
            string indexPath = Path.Combine(final, IndexName);
            Require(!File.Exists(final), "MULTIPART_DESTINATION_EXISTS");
            bool reuse = Directory.Exists(final);
            string indexHash;
            if (reuse)
            {
                using var finalRoot = new Folder(final);
                RequirePrivateSet(final);
                using var candidate = Open(indexPath);
                Require(candidate.Length <= Math.Min(JsonLimit, input.MaxPartBytes), "MULTIPART_JSON_SIZE");
                // A candidate digest is only a locator. Verify() below checks every byte
                // against the separately approved selection and reopened original source admission.
                indexHash = Digest(candidate);
            }
            else
            {
                long indexBudget = EstimateIndexBytes(plan);
                Space(outputRoot, checked(plan.Parts.Sum(p => p.BudgetedBytes) + indexBudget + (plan.Parts.Count + 2L) * 4096));
                string stage = final + ".partial-" + Guid.NewGuid().ToString("N");
                NewPrivateDirectory(stage);
                using (var stageGuard = new Folder(stage))
                {
                    var index = MultipartArchive.WriteAndVerify(plan, approvedSelection, source.OpenMember,
                        p => Create(Path.Combine(stage, MultipartArchive.FileName(p.Number))),
                        p => OpenPart(stage, p));
                    byte[] bytes = MultipartArchive.SerializeIndex(index);
                    Require(bytes.Length <= JsonLimit, "MULTIPART_JSON_SIZE");
                    indexHash = Convert.ToHexStringLower(SHA256.HashData(bytes));
                    string stagedIndex = Path.Combine(stage, IndexName);
                    using (var file = Create(stagedIndex)) { file.Write(bytes); file.Flush(true); }
                    Verify(stagedIndex, indexHash, approvedSelection);
                }
                Directory.Move(stage, final);
            }
            var verified = Verify(indexPath, indexHash, approvedSelection);
            return new(reuse ? "REUSED_VERIFIED_SET" : "VERIFIED_LOCAL_SET", indexPath, indexHash,
                new FileInfo(indexPath).Length, verified.SelectionSha256, verified.Selection.Members.Count,
                verified.Parts.Count, verified.Selection.Members.Sum(m => m.Bytes), verified.Parts.Sum(p => p.Bytes),
                admission, clock.ElapsedMilliseconds - admission);
        }
        finally { mutex.ReleaseMutex(); }
    }

    private static long EstimateIndexBytes(MultipartPlan plan)
    {
        // Upper bound on actual JSON for this selection, including escaped Unicode names.
        string hash = new('f', 64);
        var parts = plan.Parts.Select(p => new MultipartVerifiedPart(p.Number, p.Group, MultipartArchive.FileName(p.Number),
            p.BudgetedBytes, hash, p.Entries.Select(e => new MultipartVerifiedEntry(e.MemberIndex, e.EntryName,
                e.Offset, e.Bytes, e.IsChunk, hash)).ToArray())).ToArray();
        var model = new MultipartIndex(1, "CHAT_EVIDENCE_MULTIPART", plan.SelectionSha256, plan.Selection, parts, false);
        return Math.Min(plan.Selection.MaxPartBytes, JsonSerializer.SerializeToUtf8Bytes(model).Length);
    }

    private static Stream OpenPart(string directory, MultipartVerifiedPart part)
    {
        var stream = Open(Path.Combine(directory, part.FileName));
        try
        {
            Require(stream.Length == part.Bytes && stream.Length <= MultipartPlanner.DefaultMaxPartBytes, "MULTIPART_PART_LENGTH_MISMATCH");
            var records = MultipartZip.Inspect(stream);
            Require(records.All(e => e.Method == 0) && records.Count == part.Entries.Count, "MULTIPART_PART_LAYOUT");
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    public static MultipartIndex Verify(string indexPath, string indexSha256, string approvedSelection) =>
        ReadSet(indexPath, indexSha256, approvedSelection, null);

    private static MultipartIndex ReadSet(string path, string pin, string approved, Func<MultipartMember, Stream>? destination)
    {
        Require(Path.GetFileName(path) == IndexName, "MULTIPART_INDEX_NAME");
        string dir = Path.GetDirectoryName(path) ?? throw new HandoffException("MULTIPART_ROOT_INVALID", 3);
        using var folder = new Folder(dir);
        using var file = Open(path);
        var index = ReadJson<MultipartIndex>(file, pin, out long size);
        var plan = MultipartPlanner.Create(index.Selection);
        Require(size <= plan.Selection.MaxPartBytes && plan.SelectionSha256 == approved, "MULTIPART_INDEX_APPROVAL");
        var names = plan.Parts.Select(p => MultipartArchive.FileName(p.Number)).Append(IndexName).ToHashSet(StringComparer.Ordinal);
        foreach (var entry in Directory.EnumerateFileSystemEntries(dir))
            Require(names.Remove(Path.GetFileName(entry)), "MULTIPART_UNEXPECTED_OUTPUT");
        Require(names.Count == 0, "MULTIPART_MISSING_OUTPUT");
        MultipartArchive.Verify(plan, approved, index, p => OpenPart(dir, p), destination);
        return index;
    }

    public static MultipartIndex Reconstruct(string indexPath, string indexSha256, string approval, string destination)
    {
        HandoffRunner.ValidateLocation(destination);
        MultipartPlanner.ValidateMemberPath(Path.GetFileName(destination));
        string parent = Path.GetDirectoryName(destination)!;
        using var root = new Folder(parent);
        Require(!Path.Exists(destination), "MULTIPART_DESTINATION_EXISTS");
        var index = Verify(indexPath, indexSha256, approval);
        Space(parent, checked(index.Selection.Members.Sum(m => m.Bytes) + index.Selection.Members.Count * 8192L));
        string stage = Path.Combine(parent, ".reconstruct-" + Guid.NewGuid().ToString("N"));
        NewPrivateDirectory(stage);
        using (var guard = new Folder(stage))
        {
            ReadSet(indexPath, indexSha256, approval, member =>
            {
                string target = Path.Combine(stage, member.Path.Replace('/', '\\'));
                string directory = stage;
                foreach (string component in member.Path.Split('/').SkipLast(1))
                {
                    using var ancestor = new Folder(directory);
                    directory = Path.Combine(directory, component);
                    if (!Directory.Exists(directory)) NewPrivateDirectory(directory);
                }
                using var safe = new Folder(directory);
                return Create(target);
            });
            foreach (var m in index.Selection.Members)
            {
                using var result = Open(Path.Combine(stage, m.Path.Replace('/', '\\')));
                Require(result.Length == m.Bytes && Digest(result) == m.Sha256, "MULTIPART_RECONSTRUCTION_DIGEST");
            }
        }
        Directory.Move(stage, destination);
        return index;
    }
}
