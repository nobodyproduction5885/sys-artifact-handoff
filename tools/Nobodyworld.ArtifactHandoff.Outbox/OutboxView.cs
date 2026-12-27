namespace Nobodyworld.ArtifactHandoff.Outbox;

// Read means a local user copy/accepted drop, never external delivery.
public static class OutboxView
{
    public static bool IsRead(OutboxItem item) => item.FirstHandledUtc is not null;

    public static OutboxItem[] Visible(
        OutboxDocument document, string? contextKey, bool showConfirmed)
    {
        var matching = document.Items.Where(x =>
            (contextKey is null ||
             string.Equals(x.ContextKey, contextKey, StringComparison.Ordinal)) &&
            (showConfirmed || x.Status != OutboxStore.UserConfirmed)).ToArray();

        // Unread: producer-reported completion, or explicitly enqueue fallback.
        var unread = matching.Where(x => !IsRead(x))
            .OrderByDescending(x => x.CompletedUtc ?? x.EnqueuedUtc)
            .ThenBy(x => x.Multipart?.IndexSha256, StringComparer.Ordinal)
            .ThenBy(x => x.Multipart?.Number)
            .ThenBy(x => x.Id, StringComparer.Ordinal);
        // Read: first successful local handling, ascending so new reads go last.
        var read = matching.Where(IsRead)
            .OrderBy(x => x.FirstHandledUtc)
            .ThenBy(x => x.Id, StringComparer.Ordinal);
        return unread.Concat(read).ToArray();
    }
}
