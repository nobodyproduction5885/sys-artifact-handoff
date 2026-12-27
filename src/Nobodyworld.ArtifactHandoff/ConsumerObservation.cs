using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace Nobodyworld.ArtifactHandoff;

public sealed record ContextObservation(int SchemaVersion, string ObserverRepo, string ObserverCommit,
    string ObservationId, string AccountId, string ContextKey, string ChatUrl, DateTime ObservedUtc, int MatchingContexts);
public sealed record RecipientObservation(int SchemaVersion, string ConsumerRepo, string ConsumerCommit,
    string ObservationId, string AccountId, string ChatUrl, string ItemId, string Sha256, string EventId,
    string State, DateTime ObservedUtc);

// Read-only evidence comparison. A caller supplies its separately authorized owner, run and account pins.
[SupportedOSPlatform("windows")]
public static class ConsumerObservation
{
    public static object Match(string contextPath, string contextHash, string observerCommit, string id, string account,
        string contextKey, string? url, string itemId, string itemHash, string? receiptPath, string? receiptHash,
        string? consumerCommit, DateTime now)
    {
        var c = MultipartIO.ReadJson<ContextObservation>(contextPath, contextHash, out _, 65536);
        static bool Token(string? s) => s is { Length: > 0 and <= 128 } && s.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.' or ':');
        static bool Commit(string? s) => s != null && Regex.IsMatch(s, @"\A[a-f0-9]{40}\z");
        static bool Fresh(DateTime value, DateTime instant) => value.Kind == DateTimeKind.Utc &&
            value <= instant && instant - value <= TimeSpan.FromMinutes(2);
        MultipartIO.Require(now.Kind == DateTimeKind.Utc && c.SchemaVersion == 1 && c.ObserverRepo == "Nobodyworld/app-clipboard-router" &&
            Commit(observerCommit) && c.ObserverCommit == observerCommit && Token(id) && c.ObservationId == id &&
            Token(account) && c.AccountId == account && c.MatchingContexts == 1 && Fresh(c.ObservedUtc, now) &&
            url != null && c.ChatUrl == url && c.ContextKey == contextKey, "CONSUMER_CONTEXT_NOT_MATCHED");
        string state = "NOT_VERIFIED";
        string? eventId = null;
        if (receiptPath != null || receiptHash != null || consumerCommit != null)
        {
            throw new NotSupportedException("Private consumer receipts are unavailable in this source edition.");
        }
        return new { SchemaVersion = 1, Status = "LOCAL_INTENT_MATCHED", ItemId = itemId, ObservationId = id,
            ConsumerReportedState = state, ConsumerEventId = eventId, BrowserUpload = "NOT_VERIFIED" };
    }
}
