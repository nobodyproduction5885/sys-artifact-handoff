using System.Diagnostics;
using System.Text.Json;
using System.Threading;
using System.Windows.Forms;
using Nobodyworld.ArtifactHandoff;

namespace Nobodyworld.ArtifactHandoff.Outbox;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length == 0 || (args.Length == 1 && args[0] is "--help" or "-h"))
        {
            Console.WriteLine("Nobodyworld outgoing artifact outbox (Windows, on demand)");
            Console.WriteLine("  add --root ROOT --file FILE --expected-sha256 HEX64 --context-key KEY --context-label LABEL");
            Console.WriteLine("      [--chat-url https://chatgpt.com/c/...] [--origin-repo OWNER/REPO] [--run-id ID]");
            Console.WriteLine("      [--completed-utc 2026-11-05T12:34:56.0000000Z] (producer-reported)");
            Console.WriteLine("  match-context --root ROOT --item-id ID --observation FILE --observation-sha256 HEX --observer-commit SHA --observation-id ID --account-id ID");
            Console.WriteLine("  publish-set --root ROOT --index FILE --index-sha256 HEX --approved-selection HEX --completed-utc UTC [--chat-url URL]");
            Console.WriteLine("  show --root ROOT");
            Console.WriteLine("  status --root ROOT");
            Console.WriteLine("  summary --root ROOT  (read-only counts per chat and run)");
            Console.WriteLine("  archive-confirmed --root ROOT [--apply true --expected-ids-sha256 HEX64]");
            Console.WriteLine("The outbox is a drag SOURCE and user-initiated clipboard tool, never a browser uploader. No automatic copy or send.");
            return 0;
        }

        try
        {
            if (!OperatingSystem.IsWindows())
                throw new OutboxRefusal("WINDOWS_REQUIRED");
            var verb = args[0];
            var options = ParseOptions(args);
            var root = RequireValue(options, "--root");
            var store = new OutboxStore(root);

            if (verb == "match-context")
            {
                RequireOptions(options, ["--root", "--item-id", "--observation", "--observation-sha256", "--observer-commit",
                    "--observation-id", "--account-id", "--receipt", "--receipt-sha256", "--consumer-commit"],
                    "--item-id", "--observation", "--observation-sha256", "--observer-commit", "--observation-id", "--account-id");
                var item = store.Find(options["--item-id"]);
                var result = ConsumerObservation.Match(options["--observation"], options["--observation-sha256"],
                    options["--observer-commit"], options["--observation-id"], options["--account-id"], item.ContextKey,
                    item.ChatUrl, item.Id, item.Sha256, OptionalValue(options, "--receipt"), OptionalValue(options, "--receipt-sha256"),
                    OptionalValue(options, "--consumer-commit"), DateTime.UtcNow);
                Console.WriteLine(JsonSerializer.Serialize(result));
                return 0;
            }
            if (verb == "publish-set")
            {
                RequireOptions(options, ["--root", "--index", "--index-sha256", "--approved-selection", "--completed-utc", "--chat-url"],
                    "--index", "--index-sha256", "--approved-selection", "--completed-utc");
                var receipt = store.PublishMultipart(RequireValue(options, "--index"), RequireValue(options, "--index-sha256"),
                    RequireValue(options, "--approved-selection"), OutboxStore.ParseCompletedUtc(RequireValue(options, "--completed-utc"))!.Value,
                    OptionalValue(options, "--chat-url"));
                Console.WriteLine(JsonSerializer.Serialize(receipt));
                return receipt.Status == "QUEUED_MULTIPART_VERIFIED" ? 0 : 3;
            }

            if (verb == "add")
            {
                var allowed = new[] { "--root", "--file", "--expected-sha256",
                    "--context-key", "--context-label", "--chat-url",
                    "--origin-repo", "--run-id", "--completed-utc" };
                RequireOptions(options, allowed,
                    "--root", "--file", "--expected-sha256", "--context-key",
                    "--context-label");
                var item = store.Enqueue(new OutboxRequest(root,
                    RequireValue(options, "--file"),
                    RequireValue(options, "--expected-sha256"),
                    RequireValue(options, "--context-key"),
                    RequireValue(options, "--context-label"),
                    OptionalValue(options, "--chat-url"),
                    OptionalValue(options, "--origin-repo"),
                    OptionalValue(options, "--run-id"),
                    OutboxStore.ParseCompletedUtc(
                        OptionalValue(options, "--completed-utc"))));
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    SchemaVersion = 1,
                    Status = "QUEUED_LOCALLY",
                    item.Id, item.ContextKey, item.ContextLabel, item.FileName,
                    item.Bytes, item.Sha256, item.OriginRepo, item.RunId,
                    ItemStatus = item.Status,
                    BrowserUpload = "NOT_ATTEMPTED"
                }));
                return 0;
            }

            if (verb == "archive-confirmed")
            {
                RequireOptions(options,
                    ["--root", "--apply", "--expected-ids-sha256"], "--root");
                var apply = OptionalValue(options, "--apply");
                var expected = OptionalValue(options, "--expected-ids-sha256");
                if ((apply is null) != (expected is null) ||
                    (apply is not null && apply != "true"))
                    throw new OutboxRefusal("INVALID_ARGUMENTS");
                var result = store.ArchiveConfirmed(expected);
                Console.WriteLine(JsonSerializer.Serialize(result));
                return 0;
            }

            if (verb is not ("show" or "status" or "summary") || options.Count != 1)
                throw new OutboxRefusal("INVALID_ARGUMENTS");

            if (verb == "status")
            {
                var state = store.Load();
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    SchemaVersion = 1,
                    Status = "LOCAL_QUEUE_ONLY",
                    Pending = state.Items.Count(x => x.Status != OutboxStore.UserConfirmed),
                    UserConfirmed = state.Items.Count(x => x.Status == OutboxStore.UserConfirmed),
                    Items = state.Items.Select(x => new
                    {
                        x.Id, x.ContextKey, x.ContextLabel, x.ChatUrl, x.FileName,
                        x.Sha256, x.OriginRepo, x.RunId, x.Status
                    }),
                    BrowserUpload = "NOT_VERIFIED"
                }));
                return 0;
            }

            if (verb == "summary")
            {
                Console.WriteLine(JsonSerializer.Serialize(
                    OutboxSummary.Create(store.Load(), DateTime.UtcNow)));
                return 0;
            }

            if (!Environment.UserInteractive || Process.GetCurrentProcess().SessionId == 0)
                throw new OutboxRefusal("INTERACTIVE_SESSION_REQUIRED");
            // Reuse the original tray rather than stacking stale windows
            // when multiple producers publish to the same queue.
            using var window = OutboxWindowLease.Enter(store);
            if (!window.IsPrimary)
            {
                window.NotifyPrimary();
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    SchemaVersion = 1,
                    Status = "OUTBOX_SHOW_REQUEST_SIGNALLED",
                    BrowserUpload = "NOT_VERIFIED"
                }));
                return 0;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using var form = new OutboxForm(store);
            RegisteredWaitHandle? listener = null;
            form.Shown += (_, _) =>
            {
                // An early AutoReset event stays signalled until registered.
                listener = ThreadPool.RegisterWaitForSingleObject(
                    window.Notifications,
                    static (state, timedOut) =>
                    {
                        if (timedOut || state is not OutboxForm target) return;
                        try
                        {
                            if (!target.IsDisposed && target.IsHandleCreated)
                                target.BeginInvoke((MethodInvoker)target.HandleShowRequest);
                        }
                        // ObjectDisposedException derives from
                        // InvalidOperationException; one catch covers both.
                        catch (InvalidOperationException) { } // closing
                    },
                    form, Timeout.Infinite, false);
            };
            try { Application.Run(form); }
            finally { listener?.Unregister(null); }
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                SchemaVersion = 1,
                Status = "OUTBOX_CLOSED",
                Pending = store.Load().Items.Count(x => x.Status != OutboxStore.UserConfirmed),
                BrowserUpload = "NOT_VERIFIED"
            }));
            return 0;
        }
        catch (Exception e)
        {
            string code = e switch
            {
                OutboxRefusal r => r.Code,
                HandoffException h => h.Code,
                _ => "LOCAL_OUTBOX_FAILURE"
            };
            Console.Error.WriteLine(JsonSerializer.Serialize(new { ok = false, error = code }));
            return code.StartsWith("INVALID_", StringComparison.Ordinal) ? 2 : 3;
        }
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        if ((args.Length - 1) % 2 != 0)
            throw new OutboxRefusal("INVALID_ARGUMENTS");
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i += 2)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(args[i + 1]) ||
                !result.TryAdd(args[i], args[i + 1]))
                throw new OutboxRefusal("INVALID_ARGUMENTS");
        }
        return result;
    }

    private static void RequireOptions(Dictionary<string, string> provided,
        IEnumerable<string> allowed, params string[] required)
    {
        var permit = allowed.ToHashSet(StringComparer.Ordinal);
        if (provided.Keys.Any(k => !permit.Contains(k)) ||
            required.Any(k => !provided.ContainsKey(k)))
            throw new OutboxRefusal("INVALID_ARGUMENTS");
    }

    private static string RequireValue(Dictionary<string, string> map, string name) =>
        map.TryGetValue(name, out string? value) ? value :
        throw new OutboxRefusal("INVALID_ARGUMENTS");

    private static string? OptionalValue(Dictionary<string, string> map, string name) =>
        map.TryGetValue(name, out string? value) ? value : null;
}
