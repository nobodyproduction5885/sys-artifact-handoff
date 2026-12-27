using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Nobodyworld.ArtifactHandoff;

// Data-only planning. This never opens paths, accepts ZIP headers as proof,
// writes archives, or grants publication/recipient authority.
public sealed record MultipartMember(string Path, long Bytes, string Sha256, string Group);
public sealed record MultipartSelection(
    string OriginRepo, string RunId, string ContextKey, string ContextLabel,
    string SourceKind, string SourceSha256, string ManifestSha256,
    long MaxPartBytes, IReadOnlyList<MultipartMember> Members);
public sealed record MultipartEntry(int MemberIndex, string EntryName, long Offset, long Bytes, bool IsChunk);
public sealed record MultipartPart(int Number, string Group, long BudgetedBytes, IReadOnlyList<MultipartEntry> Entries);
public sealed record MultipartPlan(int SchemaVersion, string SelectionSha256,
    MultipartSelection Selection, IReadOnlyList<MultipartPart> Parts);

public static class MultipartPlanner
{
    public const long DefaultMaxPartBytes = 400_000_000;
    public const long MinPartBytes = 65_536;
    public const long MaxTotalBytes = 64L * 1024 * 1024 * 1024;
    public const int MaxMembers = 10_000;
    public const int MaxEntries = 20_000;
    public const int MaxParts = 10_000;
    // Seekable stored ZIP32: EOCD, then local and central headers per entry.
    // The writer independently measures the actual result after closing the ZIP.
    private const long PartReserve = 22;
    private const long EntryReserve = 30 + 46;
    private const string ChunkNamespace = "__nw_chunks";

    public static MultipartPlan Create(MultipartSelection selection)
    {
        ArgumentNullException.ThrowIfNull(selection);
        Require(selection.OriginRepo is { Length: <= 200 } && Matches(selection.OriginRepo, @"\ANobodyworld/[a-z0-9][a-z0-9_-]{0,199}\z"), "MULTIPART_ORIGIN_INVALID");
        Require(Matches(selection.RunId, @"\A[A-Za-z0-9_.:-]{1,128}\z"), "MULTIPART_RUN_INVALID");
        Require(SafeLabel(selection.ContextKey) && SafeLabel(selection.ContextLabel), "MULTIPART_CONTEXT_INVALID");
        Require(selection.SourceKind is "explicit-files" or "archive", "MULTIPART_SOURCE_KIND_INVALID");
        Require(Digest(selection.SourceSha256) && Digest(selection.ManifestSha256), "MULTIPART_SOURCE_DIGEST_INVALID");
        Require(selection.SourceKind != "explicit-files" ||
            selection.SourceSha256 == selection.ManifestSha256, "MULTIPART_EXPLICIT_SOURCE_MISMATCH");
        Require(selection.MaxPartBytes is >= MinPartBytes and <= DefaultMaxPartBytes, "MULTIPART_CAP_INVALID");
        Require(selection.Members is not null && selection.Members.Count is >= 1 and <= MaxMembers, "MULTIPART_MEMBER_COUNT_INVALID");

        var members = selection.Members!.ToArray();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var directories = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var member in members)
        {
            Require(member is not null, "MULTIPART_MEMBER_INVALID");
            ValidateMemberPath(member!.Path);
            Require(Digest(member.Sha256), "MULTIPART_MEMBER_DIGEST_INVALID");
            Require(Matches(member.Group, @"\A[a-z][a-z0-9-]{0,31}\z"), "MULTIPART_GROUP_INVALID");
            Require(member.Bytes >= 0 && member.Bytes <= MaxTotalBytes - total, "MULTIPART_TOTAL_BYTES_LIMIT");
            total += member.Bytes;
            Require(names.Add(member.Path), "MULTIPART_DUPLICATE_MEMBER");
            for (int i = member.Path.IndexOf('/'); i >= 0; i = member.Path.IndexOf('/', i + 1))
            {
                string prefix = member.Path[..i];
                if (directories.TryGetValue(prefix, out string? previous))
                    Require(previous == prefix, "MULTIPART_DIRECTORY_CASE_COLLISION");
                else
                    directories.Add(prefix, prefix);
            }
        }
        Require(!names.Any(directories.ContainsKey), "MULTIPART_FILE_DIRECTORY_COLLISION");

        // Group then ordinal relative path is canonical; caller enumeration
        // order does not influence approval, grouping, or retry identity.
        var ordered = members.OrderBy(m => m.Group, StringComparer.Ordinal)
            .ThenBy(m => m.Path, StringComparer.Ordinal).ToArray();
        var normalized = selection with { Members = Array.AsReadOnly(ordered) };
        var digest = Convert.ToHexString(SHA256.HashData(
            JsonSerializer.SerializeToUtf8Bytes(normalized))).ToLowerInvariant();
        var parts = new List<MultipartPart>();
        var entries = new List<MultipartEntry>();
        string? group = null;
        long used = PartReserve;
        int entryCount = 0;

        void Finish()
        {
            if (entries.Count == 0) return;
            Require(parts.Count < MaxParts, "MULTIPART_PART_COUNT_LIMIT");
            parts.Add(new MultipartPart(parts.Count + 1, group!, used,
                Array.AsReadOnly(entries.ToArray())));
            entries.Clear();
            used = PartReserve;
        }

        void Add(MultipartEntry entry)
        {
            long cost = checked(EntryBudget(entry.EntryName) + entry.Bytes);
            Require(cost <= selection.MaxPartBytes - PartReserve, "MULTIPART_ENTRY_BUDGET_EXCEEDED");
            if (cost > selection.MaxPartBytes - used) Finish();
            Require(++entryCount <= MaxEntries, "MULTIPART_ENTRY_COUNT_LIMIT");
            entries.Add(entry);
            used += cost;
        }

        for (int i = 0; i < ordered.Length; i++)
        {
            var member = ordered[i];
            if (group != member.Group)
            {
                Finish();
                group = member.Group;
            }
            long wholeCapacity = selection.MaxPartBytes - PartReserve - EntryBudget(member.Path);
            if (member.Bytes <= wholeCapacity)
            {
                Add(new MultipartEntry(i, member.Path, 0, member.Bytes, false));
                continue;
            }
            // Explicit chunks only for a member that cannot fit on an empty
            // part. The index must reconstruct the exact original member hash.
            long offset = 0;
            while (offset < member.Bytes)
            {
                string entryName = ChunkNamespace + "/" +
                    i.ToString("D5", CultureInfo.InvariantCulture) + "/" +
                    offset.ToString("D20", CultureInfo.InvariantCulture) + ".bin";
                long capacity = selection.MaxPartBytes - PartReserve - EntryBudget(entryName);
                Require(capacity > 0, "MULTIPART_CHUNK_BUDGET_INVALID");
                long count = Math.Min(capacity, member.Bytes - offset);
                Add(new MultipartEntry(i, entryName, offset, count, true));
                offset += count;
            }
        }
        Finish();
        return new MultipartPlan(1, digest, normalized, Array.AsReadOnly(parts.ToArray()));
    }

    public static MultipartPlan RequireApproved(MultipartPlan plan, string approvedSelectionSha256)
    {
        ArgumentNullException.ThrowIfNull(plan);
        // Never accept a newly computed preview as a substitute for a caller's
        // independently retained approval. Replan rather than trust altered parts.
        Require(Digest(approvedSelectionSha256), "MULTIPART_APPROVAL_INVALID");
        var rebuilt = Create(plan.Selection);
        Require(rebuilt.SelectionSha256 == approvedSelectionSha256 &&
            plan.SelectionSha256 == approvedSelectionSha256 &&
            JsonSerializer.Serialize(plan) == JsonSerializer.Serialize(rebuilt),
            "MULTIPART_SELECTION_CHANGED_OR_NOT_APPROVED");
        return rebuilt;
    }

    public static void ValidateMemberPath(string? path)
    {
        Require(path is not null && path.Length is > 0 and <= 1024, "MULTIPART_PATH_INVALID");
        string value = path!;
        Require(CanonicalUnicode(value) &&
            Encoding.UTF8.GetByteCount(value) <= 1024 &&
            !value.Any(c => char.IsControl(c) || c is '\\' or ':' or '"' or '<' or '>' or '|' or '?' or '*'),
            "MULTIPART_PATH_INVALID");
        var components = value.Split('/');
        Require(!string.Equals(components[0], ChunkNamespace, StringComparison.OrdinalIgnoreCase),
            "MULTIPART_RESERVED_PATH");
        foreach (string part in components)
        {
            Require(part.Length is > 0 and <= 255 && part is not ("." or "..") &&
                !part.EndsWith(' ') && !part.EndsWith('.'), "MULTIPART_PATH_INVALID");
            string stem = part.Split('.')[0].TrimEnd(' ');
            Require(!Regex.IsMatch(stem, @"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])\z",
                RegexOptions.CultureInvariant | RegexOptions.IgnoreCase), "MULTIPART_DEVICE_PATH");
        }
    }

    private static long EntryBudget(string name) => EntryReserve + 2L * Encoding.UTF8.GetByteCount(name);
    private static bool SafeLabel(string? value) => value is not null && value.Length is > 0 and <= 96 &&
        !string.IsNullOrWhiteSpace(value) && value == value.Trim() && CanonicalUnicode(value) && !value.Any(char.IsControl);
    private static bool CanonicalUnicode(string value)
    {
        try
        {
            _ = new UTF8Encoding(false, true).GetByteCount(value);
            return value.IsNormalized(NormalizationForm.FormC);
        }
        catch (ArgumentException) { return false; }
    }
    private static bool Digest(string? value) => Matches(value, @"\A[0-9a-f]{64}\z");
    private static bool Matches(string? value, string pattern) => value is not null &&
        Regex.IsMatch(value, pattern, RegexOptions.CultureInvariant);
    private static void Require([DoesNotReturnIf(false)] bool condition, string code)
    {
        if (!condition) throw new HandoffException(code, 2);
    }
}
