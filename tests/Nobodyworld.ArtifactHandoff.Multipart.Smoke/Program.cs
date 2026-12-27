using System.Security.Cryptography;
using System.Text.Json;
using Nobodyworld.ArtifactHandoff;

int pass = 0, fail = 0;
const long cap = MultipartPlanner.MinPartBytes;
string sha = new('a', 64);
MultipartMember Member(string path, long bytes = 10, string group = "core") =>
    new(path, bytes, sha, group);
MultipartSelection Request(params MultipartMember[] members) =>
    new("Nobodyworld/game-sample-catalog", "run-42", "game", "Sample Workshop",
        "archive", sha, new string('b', 64), cap, members);
void Assert(bool condition) { if (!condition) throw new Exception("assertion failed"); }
void Check(string name, Action action)
{
    try { action(); pass++; Console.WriteLine("PASS " + name); }
    catch (Exception ex) { fail++; Console.Error.WriteLine("FAIL " + name + ": " + ex.Message); }
}
void Refused(string code, Action action)
{
    try { action(); throw new Exception("expected refusal"); }
    catch (HandoffException ex) { Assert(ex.Code == code); }
}

Check("canonical order and selection pin", () =>
{
    var a = MultipartPlanner.Create(Request(Member("z.txt"), Member("a.txt")));
    var b = MultipartPlanner.Create(Request(Member("a.txt"), Member("z.txt")));
    Assert(JsonSerializer.Serialize(a) == JsonSerializer.Serialize(b));
    MultipartPlanner.RequireApproved(a, a.SelectionSha256);
    Refused("MULTIPART_SELECTION_CHANGED_OR_NOT_APPROVED",
        () => MultipartPlanner.RequireApproved(a, new string('0', 64)));
});
Check("change cap context source or member changes fingerprint", () =>
{
    var request = Request(Member("a.txt"));
    var baseline = MultipartPlanner.Create(request);
    foreach (var changed in new[] {
        request with { MaxPartBytes = cap + 1 },
        request with { ContextKey = "other" },
        request with { ManifestSha256 = new string('c', 64) },
        Request(Member("a.txt", 11)),
        Request(Member("a.txt", 10, "media"))
    })
        Assert(MultipartPlanner.Create(changed).SelectionSha256 != baseline.SelectionSha256);
});
Check("altered plan rejected", () =>
{
    var a = MultipartPlanner.Create(Request(Member("a.txt")));
    Refused("MULTIPART_SELECTION_CHANGED_OR_NOT_APPROVED",
        () => MultipartPlanner.RequireApproved(a with { Parts = [] }, a.SelectionSha256));
});
Check("group isolation and zero-length member", () =>
{
    var a = MultipartPlanner.Create(Request(Member("video.mp4", 0, "media"), Member("a.txt", 0)));
    Assert(a.Parts.Count == 2 && a.Parts[0].Group == "core" && a.Parts[1].Group == "media");
    Assert(a.Parts.SelectMany(p => p.Entries).All(e => e.Bytes == 0 && !e.IsChunk));
});
Check("bounded greedy parts retain original names", () =>
{
    var a = MultipartPlanner.Create(Request(Member("a.txt", 40_000), Member("b.txt", 40_000)));
    Assert(a.Parts.Count == 2 && a.Parts.All(p => p.BudgetedBytes <= cap));
    Assert(a.Parts.SelectMany(p => p.Entries).Select(e => e.EntryName).SequenceEqual(new[] {"a.txt", "b.txt"}));
});
Check("whole member at exact budget boundary", () =>
{
    // End, local and central records, plus both copies of the UTF-8 name.
    var a = MultipartPlanner.Create(Request(Member("a.txt", cap - 22 - 76 - 10)));
    Assert(a.Parts.Single().BudgetedBytes == cap && !a.Parts.Single().Entries.Single().IsChunk);
});
Check("oversize split has complete contiguous coverage", () =>
{
    const long bytes = 200_000;
    var a = MultipartPlanner.Create(Request(Member("large.bin", bytes)));
    var entries = a.Parts.SelectMany(p => p.Entries).ToArray();
    long offset = 0;
    foreach (var entry in entries)
    {
        Assert(entry.Offset == offset && entry.Bytes > 0 && entry.IsChunk &&
            entry.EntryName.StartsWith("__nw_chunks/", StringComparison.Ordinal));
        offset += entry.Bytes;
    }
    Assert(offset == bytes && entries.Length > 1 && a.Parts.All(p => p.BudgetedBytes <= cap));
    Assert(entries.Select(e => e.EntryName).Distinct().Count() == entries.Length);
});
Check("path traversal and Windows aliases refused", () =>
{
    foreach (string name in new[] {"../a", "/a", "a//b", "a/./b", "a\\b", "a:ads", "a. ", "a\nb", "a/.."})
        Refused("MULTIPART_PATH_INVALID", () => MultipartPlanner.Create(Request(Member(name))));
    foreach (string name in new[] {"CON", "dir/NUL.txt", "COM¹.log", "CONOUT$.txt"})
        Refused("MULTIPART_DEVICE_PATH", () => MultipartPlanner.Create(Request(Member(name))));
    Refused("MULTIPART_RESERVED_PATH", () => MultipartPlanner.Create(Request(Member("__NW_CHUNKS/a"))));
});
Check("case insensitive duplicate refused", () =>
    Refused("MULTIPART_DUPLICATE_MEMBER", () => MultipartPlanner.Create(Request(Member("A.txt"), Member("a.txt")))));
Check("file-directory collision refused", () =>
    Refused("MULTIPART_FILE_DIRECTORY_COLLISION", () => MultipartPlanner.Create(Request(Member("a"), Member("A/b")))));
Check("directory case collision refused", () =>
    Refused("MULTIPART_DIRECTORY_CASE_COLLISION", () => MultipartPlanner.Create(Request(Member("A/x"), Member("a/y")))));
Check("explicit selection must bind actual manifest", () =>
{
    var r = Request(Member("a")) with { SourceKind = "explicit-files" };
    Refused("MULTIPART_EXPLICIT_SOURCE_MISMATCH", () => MultipartPlanner.Create(r));
    Assert(MultipartPlanner.Create(r with { SourceSha256 = r.ManifestSha256 }).Parts.Count == 1);
});
Check("limits and malformed digest refused", () =>
{
    var r = Request(Member("a"));
    Refused("MULTIPART_CAP_INVALID", () => MultipartPlanner.Create(r with { MaxPartBytes = cap - 1 }));
    Refused("MULTIPART_TOTAL_BYTES_LIMIT", () => MultipartPlanner.Create(Request(Member("a", -1))));
    Refused("MULTIPART_TOTAL_BYTES_LIMIT", () => MultipartPlanner.Create(Request(Member("a", MultipartPlanner.MaxTotalBytes), Member("b", 1))));
    Refused("MULTIPART_MEMBER_DIGEST_INVALID", () => MultipartPlanner.Create(Request(Member("a") with { Sha256 = "no" })));
    Refused("MULTIPART_MEMBER_COUNT_INVALID", () => MultipartPlanner.Create(Request()));
});
Check("reviewed snapshot is independent of caller array", () =>
{
    var members = new[] { Member("a") };
    var a = MultipartPlanner.Create(Request(members));
    members[0] = Member("b");
    Assert(a.Selection.Members.Single().Path == "a");
    MultipartPlanner.RequireApproved(a, a.SelectionSha256);
});

string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
var random = new Random(42);
var large = new byte[140_000];
random.NextBytes(large);
var payloads = new Dictionary<string, byte[]> {
    ["core/empty.txt"] = [],
    ["core/café.txt"] = [1, 2, 3],
    ["media/large.bin"] = large
};
var archivePlan = MultipartPlanner.Create(Request(payloads.Select(p =>
    new MultipartMember(p.Key, p.Value.LongLength, Digest(p.Value),
        p.Key.StartsWith("media/", StringComparison.Ordinal) ? "media" : "core")).ToArray()));
(MultipartIndex Index, Dictionary<int, MemoryStream> Parts) Build(Func<MultipartMember, Stream>? source = null)
{
    var parts = new Dictionary<int, MemoryStream>();
    var index = MultipartArchive.WriteAndVerify(archivePlan, archivePlan.SelectionSha256,
        source ?? (m => new MemoryStream(payloads[m.Path], writable: false)),
        p => parts[p.Number] = new MemoryStream(),
        p => new MemoryStream(parts[p.Number].ToArray(), writable: false));
    return (index, parts);
}
Check("stream materialization actual caps, CRC and whole member coverage", () =>
{
    var (index, parts) = Build();
    Assert(index.Parts.Count == archivePlan.Parts.Count && index.Parts.All(p => p.Bytes <= cap));
    Assert(index.Parts.All(p => p.Bytes == parts[p.Number].ToArray().LongLength));
    Assert(index.Parts.Any(p => p.Entries.Any(e => e.IsChunk)));
    Assert(!index.BrowserUploadVerified && MultipartArchive.SerializeIndex(index).LongLength <= cap);
});
Check("repeat produces byte-identical archives and index", () =>
{
    var a = Build();
    var b = Build();
    Assert(MultipartArchive.SerializeIndex(a.Index).SequenceEqual(MultipartArchive.SerializeIndex(b.Index)));
    Assert(a.Parts.All(p => p.Value.ToArray().SequenceEqual(b.Parts[p.Key].ToArray())));
});
Check("approval refusal occurs before any source or destination access", () =>
{
    int calls = 0;
    Refused("MULTIPART_SELECTION_CHANGED_OR_NOT_APPROVED", () =>
        MultipartArchive.WriteAndVerify(archivePlan, new string('0', 64),
            _ => { calls++; return new MemoryStream(); },
            _ => { calls++; return new MemoryStream(); },
            _ => { calls++; return new MemoryStream(); }));
    Assert(calls == 0);
});
Check("stream short read refused", () =>
    Refused("MULTIPART_MEMBER_SHORT_READ", () => Build(m =>
        new MemoryStream(m.Bytes > 0 ? [] : payloads[m.Path], writable: false))));
Check("stream appended bytes refused", () =>
    Refused("MULTIPART_MEMBER_LONGER_THAN_DECLARED", () => Build(m =>
        new MemoryStream(payloads[m.Path].Concat(new byte[] { 5 }).ToArray(), writable: false))));
Check("changed same-length source refused", () =>
    Refused("MULTIPART_MEMBER_DIGEST_MISMATCH", () => Build(m =>
        new MemoryStream(m.Bytes == 3 ? new byte[] { 0, 0, 0 } : payloads[m.Path], writable: false))));
Check("changed part refused during independent readback", () =>
{
    var a = Build();
    byte[] changed = a.Parts[1].ToArray();
    changed[0] ^= 1;
    Refused("MULTIPART_PART_DIGEST_MISMATCH", () =>
        MultipartArchive.Verify(archivePlan, archivePlan.SelectionSha256, a.Index,
            p => new MemoryStream(p.Number == 1 ? changed : a.Parts[p.Number].ToArray(), writable: false)));
});
Check("changed central directory CRC refused even with updated part SHA", () =>
{
    var a = Build();
    var first = a.Index.Parts[0];
    byte[] changed = a.Parts[first.Number].ToArray();
    // First central-directory record: signature 50 4b 01 02, CRC at offset 16.
    int central = -1;
    for (int i = 0; i <= changed.Length - 46; i++)
        if (changed[i] == 0x50 && changed[i+1] == 0x4b && changed[i+2] == 1 && changed[i+3] == 2)
        { central = i; break; }
    Assert(central >= 0);
    changed[central + 16] ^= 1;
    var updated = a.Index with { Parts = a.Index.Parts.Select(p =>
        p.Number == first.Number ? p with { Sha256 = Digest(changed) } : p).ToArray() };
    Refused("MULTIPART_ZIP_CRC_MISMATCH", () =>
        MultipartArchive.Verify(archivePlan, archivePlan.SelectionSha256, updated,
            p => new MemoryStream(p.Number == first.Number ? changed : a.Parts[p.Number].ToArray(), writable: false)));
});
Check("nonempty staging stream refused", () =>
    Refused("MULTIPART_DESTINATION_NOT_EMPTY", () =>
        MultipartArchive.WriteAndVerify(archivePlan, archivePlan.SelectionSha256,
            m => new MemoryStream(payloads[m.Path], writable: false),
            _ => new MemoryStream(new byte[] { 1 }), _ => new MemoryStream())));
Check("missing or forged index parts refused", () =>
{
    var a = Build();
    Refused("MULTIPART_INDEX_MISMATCH", () => MultipartArchive.Verify(archivePlan,
        archivePlan.SelectionSha256, a.Index with { Parts = [] }, _ => throw new Exception("unexpected open")));
    Refused("MULTIPART_INDEX_MISMATCH", () => MultipartArchive.Verify(archivePlan,
        archivePlan.SelectionSha256, a.Index with { BrowserUploadVerified = true }, _ => throw new Exception("unexpected open")));
});

Check("noncanonical unicode and malformed context refused", () =>
{
    Refused("MULTIPART_PATH_INVALID", () => MultipartPlanner.Create(Request(Member("e\u0301.txt"))));
    Refused("MULTIPART_CONTEXT_INVALID", () => MultipartPlanner.Create(Request(Member("a")) with { ContextLabel = "bad\nlabel" }));
    Refused("MULTIPART_ORIGIN_INVALID", () => MultipartPlanner.Create(Request(Member("a")) with { OriginRepo = "Nobodyworld/" + new string('a', 199) }));
});
if (OperatingSystem.IsWindows())
{
    Check("real fixed drive declines an impossible output-space estimate", () =>
        Refused("MULTIPART_SPACE_INSUFFICIENT", () => MultipartIO.Space(Environment.CurrentDirectory, long.MaxValue)));
}
Console.WriteLine($"MULTIPART_CORE PASS={pass} FAIL={fail}");
return fail == 0 ? 0 : 1;
