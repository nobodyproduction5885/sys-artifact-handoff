using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Nobodyworld.ArtifactHandoff;

namespace Nobodyworld.ArtifactHandoff.Outbox;

public sealed class OutboxRefusal(string code) : Exception(code)
{
    public string Code { get; } = code;
}

public sealed record OutboxRequest(
    string Root, string File, string ExpectedSha256, string ContextKey,
    string ContextLabel, string? ChatUrl, string? OriginRepo, string? RunId,
    DateTime? CompletedUtc = null);

public sealed record OutboxItem(
    string Id, string ContextKey, string ContextLabel, string? ChatUrl,
    string FilePath, string FileName, long Bytes, string Sha256,
    string? OriginRepo, string? RunId, string Status,
    DateTime EnqueuedUtc, DateTime? OsCopyReturnedUtc, DateTime? UserConfirmedUtc,
    DateTime? CompletedUtc = null, DateTime? FirstHandledUtc = null,
    string? FirstHandleKind = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] MultipartTag? Multipart = null);

public sealed record OutboxDocument(int SchemaVersion, List<OutboxItem> Items,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<MultipartPublication>? Publications = null);

public sealed record OutboxArchiveResult(
    int SchemaVersion, string Status, int ConfirmedItems, int PendingItems,
    string EligibleIdsSha256, string? ArchiveFile, string? ArchiveSha256);

/// <summary>
/// Local run-owned durable handoff intent. Never an authenticated browser receipt.
/// The file security boundary is the already qualified HandoffRunner.inspect.
/// </summary>
public sealed partial class OutboxStore
{
    public const string Ready = "READY";
    public const string OsDropUnverified = "OS_DROP_RETURNED_NOT_UPLOADED";
    public const string UserConfirmed = "USER_CONFIRMED_ATTACHED";
    public const string CopyOutput = "COPY_OUTPUT";
    public const string CopyAttachment = "COPY_ATTACHMENT";
    public const string DragAttachment = "DRAG_ATTACHMENT";
    private const int MaxItems = 256;
    private const int MaxStateBytes = 1024 * 1024;
    private const string StateFile = "outbox.json";
    private const string LockFile = "outbox.lock";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly Regex ContextId = new(
        @"^[A-Za-z0-9_.:-]{1,96}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Hex64 = new(
        @"^[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Origin = new(
        @"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex ChatPath = new(
        @"^/(?:c/[A-Za-z0-9_-]+|g/[A-Za-z0-9_-]+/c/[A-Za-z0-9_-]+)\z",
        RegexOptions.CultureInvariant);

    public string Root { get; }
    private string StatePath => Path.Combine(Root, StateFile);
    private string LockPath => Path.Combine(Root, LockFile);

    public OutboxStore(string root) => Root = ValidateRoot(root);

    // Optional producer assertion, never silently inferred from enqueue time.
    public static DateTime? ParseCompletedUtc(string? value)
    {
        if (value is null) return null;
        if (!DateTime.TryParseExact(value, "O", CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind, out var parsed) ||
            parsed.Kind != DateTimeKind.Utc ||
            parsed > DateTime.UtcNow.AddMinutes(1))
            throw new OutboxRefusal("INVALID_COMPLETION_UTC");
        return parsed;
    }

    public OutboxDocument Load()
    {
        if (!File.Exists(StatePath)) return new OutboxDocument(1, []);
        var stat = new FileInfo(StatePath);
        if ((stat.Attributes & FileAttributes.ReparsePoint) != 0 ||
            stat.Length is <= 0 or > MaxStateBytes)
            throw new OutboxRefusal("STATE_NOT_ADMISSIBLE");
        try
        {
            var data = JsonSerializer.Deserialize<OutboxDocument>(File.ReadAllText(StatePath));
            if (data is null || data.SchemaVersion != 1 || data.Items is null ||
                data.Items.Count > MaxItems || data.Items.Any(item => !ValidStoredItem(item)) ||
                data.Items.Select(item => item.Id).Distinct(StringComparer.Ordinal).Count()
                    != data.Items.Count || !ValidPublications(data))
                throw new OutboxRefusal("STATE_INVALID");
            return data;
        }
        catch (JsonException)
        {
            throw new OutboxRefusal("STATE_INVALID");
        }
    }

    private ArtifactSnapshot InspectRequest(OutboxRequest input)
    {
        if (!string.Equals(ValidateRoot(input.Root), Root,
            StringComparison.OrdinalIgnoreCase))
            throw new OutboxRefusal("ROOT_MISMATCH");
        ValidateContext(input.ContextKey, input.ContextLabel, input.ChatUrl);
        if (input.OriginRepo is not null &&
            (input.OriginRepo.Length > 200 || !Origin.IsMatch(input.OriginRepo)))
            throw new OutboxRefusal("INVALID_ORIGIN");
        if (input.RunId is not null && !ContextId.IsMatch(input.RunId))
            throw new OutboxRefusal("INVALID_RUN_ID");
        if (!Hex64.IsMatch(input.ExpectedSha256))
            throw new OutboxRefusal("INVALID_DIGEST");
        if (input.CompletedUtc is { } completed &&
            (completed.Kind != DateTimeKind.Utc ||
             completed > DateTime.UtcNow.AddMinutes(1)))
            throw new OutboxRefusal("INVALID_COMPLETION_UTC");

        // No copying, zip generation or implicit Explorer selection during enqueue.
        var snapshot = Inspect(input.File, input.ExpectedSha256);
        if (string.Equals(input.File, StatePath, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(input.File, LockPath, StringComparison.OrdinalIgnoreCase))
            throw new OutboxRefusal("STATE_FILE_NOT_ARTIFACT");

        return snapshot;
    }

    public OutboxItem Enqueue(OutboxRequest input)
    {
        var snapshot = InspectRequest(input);
        using var guard = AcquireLock();
        var document = Load();
        int before = document.Items.Count;
        var item = Put(document, input, snapshot, null);
        if (document.Items.Count != before) Persist(document);
        return item;
    }

    private static OutboxItem Put(OutboxDocument document, OutboxRequest input, ArtifactSnapshot snapshot, MultipartTag? tag)
    {
        var collision = document.Items.FirstOrDefault(x => x.ContextKey == input.ContextKey &&
            (x.ContextLabel != input.ContextLabel ||
             !string.Equals(x.ChatUrl, input.ChatUrl, StringComparison.Ordinal)));
        if (collision is not null) throw new OutboxRefusal("CONTEXT_IDENTITY_CONFLICT");
        var prior = document.Items.FirstOrDefault(x =>
            x.ContextKey == input.ContextKey &&
            string.Equals(x.FilePath, input.File, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.Sha256, snapshot.Sha256, StringComparison.OrdinalIgnoreCase) &&
            x.RunId == input.RunId);
        if (prior is not null)
        {
            if (!string.Equals(prior.OriginRepo, input.OriginRepo,
                StringComparison.Ordinal))
                throw new OutboxRefusal("ORIGIN_IDENTITY_CONFLICT");
            if (input.CompletedUtc is not null &&
                input.CompletedUtc != prior.CompletedUtc)
                throw new OutboxRefusal("COMPLETION_IDENTITY_CONFLICT");
            if (tag != null && prior.Multipart != tag) throw new OutboxRefusal("MULTIPART_ITEM_CONFLICT");
            return prior;
        }
        if (document.Items.Count == MaxItems) throw new OutboxRefusal("OUTBOX_FULL");

        var item = new OutboxItem(Guid.NewGuid().ToString("N"), input.ContextKey,
            input.ContextLabel, input.ChatUrl, input.File, snapshot.Name,
            snapshot.Bytes, snapshot.Sha256, input.OriginRepo, input.RunId,
            Ready, DateTime.UtcNow, null, null, input.CompletedUtc, Multipart: tag);
        document.Items.Add(item);
        return item;
    }

    /// <summary>Check again immediately before allowing a native drag source.</summary>
    public OutboxItem VerifyForDrag(string id)
    {
        var item = Find(id);
        if (item.Status == UserConfirmed) throw new OutboxRefusal("ALREADY_CONFIRMED");
        var observed = Inspect(item.FilePath, item.Sha256);
        if (observed.Bytes != item.Bytes ||
            !string.Equals(observed.Name, item.FileName, StringComparison.Ordinal))
            throw new OutboxRefusal("SOURCE_CHANGED");
        return item;
    }

    /// <summary>
    /// Call ONLY after the WinForms DoDragDrop(Copy) API returns Copy.
    /// Not evidence that ChatGPT or another external service accepted the upload.
    /// </summary>
    public OutboxItem RecordOsCopyReturned(string id)
    {
        VerifyForDrag(id);
        return Update(id, item =>
        {
            var now = DateTime.UtcNow;
            return item with
            {
                Status = OsDropUnverified, OsCopyReturnedUtc = now,
                FirstHandledUtc = item.FirstHandledUtc ?? now,
                FirstHandleKind = item.FirstHandleKind ?? DragAttachment
            };
        });
    }

    // Record ONLY after the OS accepts the explicit clipboard effect.
    // The first handling time never attests website upload or message send.
    public OutboxItem RecordLocalCopy(string id, string kind)
    {
        if (kind is not (CopyOutput or CopyAttachment))
            throw new OutboxRefusal("INVALID_HANDLE_KIND");
        return Update(id, item =>
        {
            if (item.Status == UserConfirmed)
                throw new OutboxRefusal("ALREADY_CONFIRMED");
            return item.FirstHandledUtc is not null ? item : item with
            {
                FirstHandledUtc = DateTime.UtcNow, FirstHandleKind = kind
            };
        });
    }

    // Attention state only; never changes attachment confirmation.
    public OutboxItem MarkUnread(string id) =>
        Update(id, item => item with
        {
            FirstHandledUtc = null, FirstHandleKind = null
        });

    /// <summary>
    /// User-facing action AFTER visually confirming the correct chat attachment.
    /// It is a user statement, not browser-authenticated proof.
    /// </summary>
    public OutboxItem RecordUserConfirmation(string id) =>
        Update(id, item => item with
        {
            Status = UserConfirmed, UserConfirmedUtc = DateTime.UtcNow
        });

    public OutboxItem Find(string id)
    {
        if (!Regex.IsMatch(id, @"^[a-f0-9]{32}\z", RegexOptions.CultureInvariant))
            throw new OutboxRefusal("INVALID_ITEM_ID");
        return Load().Items.SingleOrDefault(x => x.Id == id) ??
            throw new OutboxRefusal("ITEM_NOT_FOUND");
    }

    /// <summary>
    /// Explicit reviewed housekeeping. Preview never changes the queue. Apply
    /// requires the exact fingerprint of the confirmed IDs seen in the preview;
    /// rechecks the targets under the exclusive writer lock. Pending items and
    /// source artifact bytes are never modified or discarded.
    /// </summary>
    public OutboxArchiveResult ArchiveConfirmed(string? reviewedIdsSha256)
    {
        if (reviewedIdsSha256 is not null && !Hex64.IsMatch(reviewedIdsSha256))
            throw new OutboxRefusal("INVALID_ARCHIVE_FINGERPRINT");

        // A preview must be strictly read-only (including no lock-file
        // creation). Apply rechecks the exact reviewed target IDs under lock.
        using var guard = reviewedIdsSha256 is null ? null : AcquireLock();
        var document = Load();
        var confirmed = document.Items.Where(x => x.Status == UserConfirmed)
            .OrderBy(x => x.Id, StringComparer.Ordinal).ToList();
        var idBytes = Encoding.UTF8.GetBytes(string.Join("\n", confirmed.Select(x => x.Id)));
        var fingerprint = Convert.ToHexString(SHA256.HashData(idBytes)).ToLowerInvariant();
        var remaining = document.Items.Count - confirmed.Count;

        if (reviewedIdsSha256 is null)
            return new OutboxArchiveResult(1, "ARCHIVE_PREVIEW_ONLY", confirmed.Count,
                remaining, fingerprint, null, null);

        if (!string.Equals(fingerprint, reviewedIdsSha256,
            StringComparison.OrdinalIgnoreCase))
            throw new OutboxRefusal("ARCHIVE_TARGETS_CHANGED");
        if (confirmed.Count == 0)
            throw new OutboxRefusal("NO_CONFIRMED_ITEMS");

        var archiveDir = Path.Combine(Root, "archives");
        if (File.Exists(archiveDir))
            throw new OutboxRefusal("ARCHIVE_DIRECTORY_NOT_ADMISSIBLE");
        if (!Directory.Exists(archiveDir))
            Directory.CreateDirectory(archiveDir);
        if ((File.GetAttributes(archiveDir) & FileAttributes.ReparsePoint) != 0)
            throw new OutboxRefusal("ARCHIVE_DIRECTORY_REPARSE");

        var name = "outbox-archive-" + Guid.NewGuid().ToString("N") + ".json";
        var finalPath = Path.Combine(archiveDir, name);
        var temporary = finalPath + ".partial";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew,
                FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, new OutboxDocument(1, confirmed),
                    JsonOptions);
                stream.Flush(flushToDisk: true);
            }
            if (new FileInfo(temporary).Length is <= 0 or > MaxStateBytes)
                throw new OutboxRefusal("ARCHIVE_TOO_LARGE");
            var archiveSnapshot =
                JsonSerializer.Deserialize<OutboxDocument>(File.ReadAllText(temporary));
            if (archiveSnapshot is null || archiveSnapshot.SchemaVersion != 1 ||
                archiveSnapshot.Items is null ||
                archiveSnapshot.Items.Count != confirmed.Count ||
                archiveSnapshot.Items.Any(x => x.Status != UserConfirmed) ||
                !archiveSnapshot.Items.Select(x => x.Id).SequenceEqual(
                    confirmed.Select(x => x.Id), StringComparer.Ordinal))
                throw new OutboxRefusal("ARCHIVE_VERIFICATION_FAILED");

            var digest = Convert.ToHexString(
                SHA256.HashData(File.ReadAllBytes(temporary))).ToLowerInvariant();
            File.Move(temporary, finalPath);

            // Archive is durable BEFORE shrinking active state. An interruption
            // during queue persistence may leave duplicate historical records,
            // but it cannot silently lose confirmed evidence or pending items.
            foreach (var publication in document.Publications ?? [])
                publication.ArchivedIds.AddRange(confirmed.Where(x => x.Multipart?.IndexSha256 == publication.IndexSha256 &&
                    publication.Ids.Contains(x.Id)).Select(x => x.Id));
            document.Items.RemoveAll(x => x.Status == UserConfirmed);
            Persist(document);
            var post = Load();
            if (post.Items.Count != remaining ||
                post.Items.Any(x => x.Status == UserConfirmed) ||
                post.Items.Any(x => confirmed.Any(y => y.Id == x.Id)))
                throw new OutboxRefusal("ARCHIVE_POSTCONDITION_FAILED");
            return new OutboxArchiveResult(1, "CONFIRMED_ITEMS_ARCHIVED",
                confirmed.Count, remaining, fingerprint,
                "archives/" + name, digest);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    public static bool IsAcceptedChatUrl(string? url)
    {
        if (url is null) return true;
        return Uri.TryCreate(url, UriKind.Absolute, out var parsed) &&
            parsed.Scheme == Uri.UriSchemeHttps &&
            string.Equals(parsed.Host, "chatgpt.com", StringComparison.OrdinalIgnoreCase) &&
            parsed.IsDefaultPort &&
            parsed.UserInfo.Length == 0 &&
            parsed.Fragment.Length == 0 &&
            parsed.Query.Length == 0 &&
            ChatPath.IsMatch(parsed.AbsolutePath);
    }

    private static void ValidateContext(string key, string label, string? url)
    {
        if (string.IsNullOrWhiteSpace(key) || !ContextId.IsMatch(key) ||
            string.IsNullOrWhiteSpace(label) ||
            label.Length > 96 || label.Any(char.IsControl))
            throw new OutboxRefusal("INVALID_CONTEXT");
        if (!IsAcceptedChatUrl(url))
            throw new OutboxRefusal("INVALID_CHAT_URL");
    }

    private static ArtifactSnapshot Inspect(string path, string? digest)
    {
        try
        {
            return HandoffRunner.Run(
                new HandoffOptions("inspect", path, digest, null, null),
                new NeverPresent()).Artifact;
        }
        catch (HandoffException e)
        {
            throw new OutboxRefusal(e.Code);
        }
    }

    private OutboxItem Update(string id, Func<OutboxItem, OutboxItem> replace)
    {
        using var guard = AcquireLock();
        var document = Load();
        var index = document.Items.FindIndex(x => x.Id == id);
        if (index < 0) throw new OutboxRefusal("ITEM_NOT_FOUND");
        document.Items[index] = replace(document.Items[index]);
        Persist(document);
        return document.Items[index];
    }

    private FileStream AcquireLock()
    {
        if (File.Exists(LockPath) &&
            (File.GetAttributes(LockPath) & FileAttributes.ReparsePoint) != 0)
            throw new OutboxRefusal("LOCK_REPARSE");
        try
        {
            return new FileStream(LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite,
                FileShare.None);
        }
        catch (IOException)
        {
            throw new OutboxRefusal("OUTBOX_BUSY");
        }
    }

    private void Persist(OutboxDocument document)
    {
        // Atomic replacement. Never mutate a producer file or a shared repository.
        if (File.Exists(StatePath) &&
            (File.GetAttributes(StatePath) & FileAttributes.ReparsePoint) != 0)
            throw new OutboxRefusal("STATE_NOT_ADMISSIBLE");
        string temporary = Path.Combine(Root, "outbox-write-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None))
            {
                JsonSerializer.Serialize(stream, document, JsonOptions);
                stream.Flush(flushToDisk: true);
            }
            if (new FileInfo(temporary).Length > MaxStateBytes)
                throw new OutboxRefusal("OUTBOX_FULL");
            File.Move(temporary, StatePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static bool ValidStoredItem(OutboxItem? item)
    {
        if (item is null || !Regex.IsMatch(item.Id ?? "", @"^[a-f0-9]{32}\z") ||
            string.IsNullOrWhiteSpace(item.ContextKey) ||
            string.IsNullOrWhiteSpace(item.ContextLabel) ||
            string.IsNullOrWhiteSpace(item.FileName) ||
            item.Status is not (Ready or OsDropUnverified or UserConfirmed) ||
            !Hex64.IsMatch(item.Sha256 ?? "") || item.Bytes < 0 ||
            item.Bytes > HandoffRunner.MaxFileBytes ||
            string.IsNullOrWhiteSpace(item.FilePath) ||
            !Path.IsPathFullyQualified(item.FilePath) ||
            item.FileName != Path.GetFileName(item.FilePath) ||
            (item.OriginRepo is not null && !Origin.IsMatch(item.OriginRepo)) ||
            (item.RunId is not null && !ContextId.IsMatch(item.RunId)) ||
            (item.CompletedUtc.HasValue &&
             item.CompletedUtc.Value.Kind != DateTimeKind.Utc) ||
            (item.FirstHandledUtc.HasValue &&
             item.FirstHandledUtc.Value.Kind != DateTimeKind.Utc) ||
            (item.FirstHandledUtc.HasValue !=
             (item.FirstHandleKind is not null)) ||
            (item.FirstHandleKind is not null &&
             item.FirstHandleKind is not (CopyOutput or CopyAttachment or DragAttachment)))
            return false;
        try { ValidateContext(item.ContextKey, item.ContextLabel, item.ChatUrl); }
        catch (OutboxRefusal) { return false; }
        return true;
    }

    private static string ValidateRoot(string root)
    {
        if (!OperatingSystem.IsWindows()) throw new OutboxRefusal("WINDOWS_REQUIRED");
        if (string.IsNullOrWhiteSpace(root) || root.Any(char.IsControl) ||
            root.Contains('/') || root.Contains('"') ||
            !Regex.IsMatch(root, @"^[A-Za-z]:\\", RegexOptions.CultureInvariant) ||
            !Path.IsPathFullyQualified(root))
            throw new OutboxRefusal("ROOT_NOT_LOCAL");
        var absolute = Path.GetFullPath(root);
        if (!string.Equals(absolute.TrimEnd('\\'), root.TrimEnd('\\'),
            StringComparison.OrdinalIgnoreCase) || !Directory.Exists(absolute))
            throw new OutboxRefusal("ROOT_NONCANONICAL");
        var drive = new DriveInfo(Path.GetPathRoot(absolute)!);
        if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
            throw new OutboxRefusal("ROOT_NOT_FIXED");
        for (DirectoryInfo? d = new DirectoryInfo(absolute); d is not null; d = d.Parent)
        {
            if ((d.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new OutboxRefusal("ROOT_REPARSE");
        }
        return absolute;
    }

    private sealed class NeverPresent : IArtifactPresenter
    {
        public void RequestSelection(string _) => throw new OutboxRefusal("NO_EXPLORER_DURING_INSPECT");
    }
}
