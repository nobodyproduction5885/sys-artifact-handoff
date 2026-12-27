using Nobodyworld.ArtifactHandoff;

namespace Nobodyworld.ArtifactHandoff.Outbox;

public sealed record MultipartTag(string SelectionSha256, string IndexSha256, int Number, int PartCount, string Group);
public sealed record MultipartPublication(string OriginRepo, string RunId, string ContextKey, string ContextLabel,
    string? ChatUrl, DateTime CompletedUtc, string SelectionSha256, string IndexSha256, string IndexPath,
    int PartCount, List<string> Ids, List<string> ArchivedIds);
public sealed record MultipartQueueSlot(int Number, string Group, string FileName, long Bytes, string Sha256,
    string? Id, string State, DateTime? FirstHandledUtc);
public sealed record MultipartQueueReceipt(int SchemaVersion, string Status, string LocalSet, string? Failure,
    string ManifestSha256, string IndexSha256, string SelectionSha256, string OriginRepo, string RunId,
    string ContextKey, string ContextLabel, string? ChatUrl, DateTime CompletedUtc, List<MultipartQueueSlot> Items,
    string BrowserUpload = "NOT_VERIFIED");

public sealed partial class OutboxStore
{
    private static bool ValidPublications(OutboxDocument doc)
    {
        var links = new HashSet<string>(StringComparer.Ordinal);
        var runs = new HashSet<(string, string, string)>();
        var active = doc.Items.ToDictionary(x => x.Id, x => x, StringComparer.Ordinal);
        foreach (var p in doc.Publications ?? [])
        {
            if (p is null || p.Ids is null || p.ArchivedIds is null || p.PartCount is < 1 or > MultipartPlanner.MaxParts ||
                !Hex64.IsMatch(p.IndexSha256 ?? "") || !Hex64.IsMatch(p.SelectionSha256 ?? "") ||
                p.Ids.Count > p.PartCount + 1 || p.CompletedUtc.Kind != DateTimeKind.Utc ||
                !runs.Add((p.OriginRepo, p.RunId, p.ContextKey))) return false;
            var archived = p.ArchivedIds.ToHashSet(StringComparer.Ordinal);
            if (archived.Count != p.ArchivedIds.Count || !archived.IsSubsetOf(p.Ids)) return false;
            for (int i = 0; i < p.Ids.Count; i++)
            {
                string id = p.Ids[i];
                if (id is not { Length: 32 } || !id.All(char.IsAsciiHexDigit) || !links.Add(id)) return false;
                if (archived.Contains(id)) { if (active.ContainsKey(id)) return false; continue; }
                if (!active.TryGetValue(id, out var item) || item.Multipart is not {} tag ||
                    tag.Number != i || tag.PartCount != p.PartCount || tag.IndexSha256 != p.IndexSha256 ||
                    tag.SelectionSha256 != p.SelectionSha256 || item.OriginRepo != p.OriginRepo || item.RunId != p.RunId ||
                    item.ContextKey != p.ContextKey || item.ContextLabel != p.ContextLabel || item.ChatUrl != p.ChatUrl ||
                    item.CompletedUtc != p.CompletedUtc) return false;
            }
        }
        return doc.Items.All(x => x.Multipart == null || links.Contains(x.Id));
    }

    public MultipartQueueReceipt PublishMultipart(string indexPath, string indexHash, string approval,
        DateTime completedUtc, string? chatUrl = null)
    {
        var set = MultipartSet.Verify(indexPath, indexHash, approval);
        var s = set.Selection;
        ValidateContext(s.ContextKey, s.ContextLabel, chatUrl);
        var slots = new List<MultipartQueueSlot> { new(0, "index", MultipartSet.IndexName, new FileInfo(indexPath).Length,
            indexHash, null, "NOT_ENQUEUED", null) };
        slots.AddRange(set.Parts.Select(p => new MultipartQueueSlot(p.Number, p.Group, p.FileName, p.Bytes, p.Sha256,
            null, "NOT_ENQUEUED", null)));
        string? failure = null;
        MultipartPublication? FindSet(OutboxDocument d) => d.Publications?.SingleOrDefault(p =>
            p.OriginRepo == s.OriginRepo && p.RunId == s.RunId && p.ContextKey == s.ContextKey);
        using var guard = AcquireLock();
        var doc = Load();
        var publication = FindSet(doc);
        if (publication == null)
        {
            publication = new(s.OriginRepo, s.RunId, s.ContextKey, s.ContextLabel, chatUrl, completedUtc, approval,
                indexHash, indexPath, set.Parts.Count, [], []);
            doc = doc with { Publications = doc.Publications ?? [] };
            doc.Publications.Add(publication);
        }
        else if (publication.ContextLabel != s.ContextLabel || publication.ChatUrl != chatUrl ||
            publication.SelectionSha256 != approval || publication.IndexSha256 != indexHash ||
            !StringComparer.OrdinalIgnoreCase.Equals(indexPath, publication.IndexPath) ||
            publication.PartCount != set.Parts.Count || publication.CompletedUtc != completedUtc)
            throw new OutboxRefusal("MULTIPART_PUBLICATION_IDENTITY_CONFLICT");

        try
        {
            foreach (var slot in slots)
            {
                string path = Path.Combine(Path.GetDirectoryName(indexPath)!, slot.FileName);
                var request = new OutboxRequest(Root, path, slot.Sha256, s.ContextKey, s.ContextLabel, chatUrl,
                    s.OriginRepo, s.RunId, completedUtc);
                var snapshot = InspectRequest(request);
                var tag = new MultipartTag(approval, indexHash, slot.Number, set.Parts.Count, slot.Group);
                if (slot.Number < publication.Ids.Count)
                {
                    string previous = publication.Ids[slot.Number];
                    if (publication.ArchivedIds.Contains(previous)) continue;
                    var row = doc.Items.Single(x => x.Id == previous);
                    if (row.Multipart != tag || row.Bytes != snapshot.Bytes ||
                        !StringComparer.OrdinalIgnoreCase.Equals(row.Sha256, snapshot.Sha256) ||
                        !StringComparer.OrdinalIgnoreCase.Equals(row.FilePath, path))
                        throw new OutboxRefusal("MULTIPART_QUEUE_READBACK_CONFLICT");
                    continue;
                }
                var item = Put(doc, request, snapshot, tag);
                publication.Ids.Add(item.Id);
                Persist(doc); // The queue item and its retry identity commit together.
            }
        }
        catch (OutboxRefusal error) { failure = error.Code; }
        catch (IOException) { failure = "MULTIPART_QUEUE_WRITE_FAILED"; }
        catch (UnauthorizedAccessException) { failure = "MULTIPART_QUEUE_ACCESS_REFUSED"; }

        var observed = Load();
        var saved = FindSet(observed);
        if (saved != null)
        {
            var rows = observed.Items.ToDictionary(x => x.Id);
            for (int i = 0; i < saved.Ids.Count; i++)
            {
                string id = saved.Ids[i];
                rows.TryGetValue(id, out var row);
                slots[i] = slots[i] with { Id = id, State = row?.Status ?? "ARCHIVED_USER_CONFIRMED",
                    FirstHandledUtc = row?.FirstHandledUtc };
            }
        }
        bool complete = failure == null && saved?.Ids.Count == slots.Count;
        return new(1, complete ? "QUEUED_MULTIPART_VERIFIED" : "PARTIAL_MULTIPART_PUBLICATION", "VERIFIED_LOCAL_SET",
            failure, s.ManifestSha256, indexHash, approval, s.OriginRepo, s.RunId, s.ContextKey, s.ContextLabel, chatUrl,
            completedUtc, slots);
    }
}
