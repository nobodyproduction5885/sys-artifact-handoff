namespace Nobodyworld.ArtifactHandoff.Outbox;

// Active-queue projection only; no upload attestation or operator-time claim.
public sealed record OutboxSummaryCounts(
    int Ready, int OsCopyNotVerified, int UserConfirmed, int Pending, int Total);

public sealed record OutboxRunSummary(
    string? OriginRepo, string? RunId, OutboxSummaryCounts Counts);

public sealed record OutboxContextSummary(
    string ContextKey, string ContextLabel, OutboxSummaryCounts Counts,
    long? OldestPendingAgeSeconds, OutboxRunSummary[] Runs);

public sealed record OutboxSummaryResponse(
    int SchemaVersion, string Status, string BrowserUpload, DateTime ObservedUtc,
    OutboxSummaryCounts Counts, long? OldestPendingAgeSeconds,
    OutboxContextSummary[] Contexts);

public static class OutboxSummary
{
    public static OutboxSummaryCounts Count(IEnumerable<OutboxItem> source)
    {
        var items = source.ToArray();
        int ready = items.Count(x => x.Status == OutboxStore.Ready);
        int osCopy = items.Count(x => x.Status == OutboxStore.OsDropUnverified);
        int confirmed = items.Count(x => x.Status == OutboxStore.UserConfirmed);
        return new OutboxSummaryCounts(
            ready, osCopy, confirmed, ready + osCopy, items.Length);
    }

    public static OutboxSummaryResponse Create(OutboxDocument document, DateTime observedUtc)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (observedUtc.Kind != DateTimeKind.Utc)
            throw new ArgumentException("UTC_OBSERVATION_REQUIRED", nameof(observedUtc));
        var contexts = document.Items
            .GroupBy(x => new { x.ContextKey, x.ContextLabel })
            .OrderBy(g => g.Key.ContextLabel, StringComparer.OrdinalIgnoreCase)
            .ThenBy(g => g.Key.ContextKey, StringComparer.Ordinal)
            .Select(group => new OutboxContextSummary(
                group.Key.ContextKey, group.Key.ContextLabel, Count(group),
                OldestPendingAgeSeconds(group, observedUtc),
                group.GroupBy(item => new { item.OriginRepo, item.RunId })
                    .OrderBy(g => g.Key.OriginRepo ?? "", StringComparer.Ordinal)
                    .ThenBy(g => g.Key.RunId ?? "", StringComparer.Ordinal)
                    .Select(g => new OutboxRunSummary(
                        g.Key.OriginRepo, g.Key.RunId, Count(g)))
                    .ToArray()))
            .ToArray();
        return new OutboxSummaryResponse(
            1, "LOCAL_QUEUE_SUMMARY_ONLY", "NOT_VERIFIED", observedUtc,
            Count(document.Items), OldestPendingAgeSeconds(document.Items, observedUtc),
            contexts);
    }

    private static long? OldestPendingAgeSeconds(
        IEnumerable<OutboxItem> items, DateTime observedUtc)
    {
        var pending = items.Where(x => x.Status != OutboxStore.UserConfirmed)
            .Select(x => Math.Max(0L, (long)Math.Floor(
                (observedUtc - x.EnqueuedUtc.ToUniversalTime()).TotalSeconds)))
            .ToArray();
        return pending.Length == 0 ? null : pending.Max();
    }
}
