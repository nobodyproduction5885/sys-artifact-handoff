using System.Diagnostics;
using System.Text.Json;
using System.Windows.Forms;
using Nobodyworld.ArtifactHandoff;

namespace Nobodyworld.ArtifactHandoff.Goalpost;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length == 0 || (args.Length == 1 && args[0] is "--help" or "-h"))
        {
            Console.WriteLine("Goalpost local receiver: ingest-file --root ROOT --file FILE --expected-sha256 HEX");
            Console.WriteLine("  ingest-stdin --root ROOT --name SAFE_NAME --expected-sha256 HEX");
            Console.WriteLine("  drop --root ROOT [--expected-sha256 HEX]");
            Console.WriteLine("  verify --receipt ABSOLUTE_RECEIPT_PATH");
            Console.WriteLine("CLI/file-drop/stream use one bounded local receiver. No browser upload or shell execution.");
            return 0;
        }

        try
        {
            if (!OperatingSystem.IsWindows())
                throw new GoalpostRefusal("WINDOWS_REQUIRED");
            var command = args[0];
            var options = ParseOptions(args);
            GoalpostDelivery? delivery = null;

            switch (command)
            {
                case "ingest-file":
                    Require(options, "--root", "--file", "--expected-sha256");
                    delivery = GoalpostReceiver.ReceiveCliFile(options["--root"],
                        options["--file"], options["--expected-sha256"]);
                    break;

                case "ingest-stdin":
                    Require(options, "--root", "--name", "--expected-sha256");
                    using (Stream input = Console.OpenStandardInput())
                    {
                        delivery = GoalpostReceiver.ReceiveCliStream(options["--root"],
                            input, options["--name"], options["--expected-sha256"]);
                    }
                    break;

                case "drop":
                    // Only the GUI file-drop mode requires an interactive desktop.
                    // Refuse Session 0 and background hosts before registering any OLE target.
                    if (!Environment.UserInteractive || Process.GetCurrentProcess().SessionId == 0)
                        throw new GoalpostRefusal("INTERACTIVE_SESSION_REQUIRED");
                    if (options.Count != 1 && options.Count != 2)
                        throw new GoalpostRefusal("INVALID_ARGUMENTS");
                    if (!options.ContainsKey("--root") ||
                        options.Keys.Any(x => x is not ("--root" or "--expected-sha256")))
                        throw new GoalpostRefusal("INVALID_ARGUMENTS");
                    options.TryGetValue("--expected-sha256", out string? optionalDigest);
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    using (var form = new GoalpostForm(options["--root"], optionalDigest))
                    {
                        Application.Run(form);
                        delivery = form.LastDelivery;
                    }
                    if (delivery is null)
                        throw new GoalpostRefusal("DROP_NOT_COMPLETED");
                    break;

                case "verify":
                    Require(options, "--receipt");
                    var verified = GoalpostReceiver.VerifyStoredReceipt(options["--receipt"]);
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        SchemaVersion = 1, Status = "STORED_BYTES_VERIFIED",
                        verified.Route, verified.Bytes, verified.Sha256,
                        ExternalUpload = verified.ExternalUpload
                    }));
                    return 0;

                default:
                    throw new GoalpostRefusal("INVALID_OPERATION");
            }

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                SchemaVersion = 1, delivery.Receipt.Status, delivery.Receipt.Route,
                Artifact = new { Name = delivery.Receipt.OriginalName,
                    delivery.Receipt.Bytes, delivery.Receipt.Sha256 },
                delivery.ReceiptPath,
                delivery.Receipt.OsFileDropEventObserved,
                delivery.Receipt.ExternalUpload,
                delivery.Receipt.BrowserAttachment
            }));
            return 0;
        }
        catch (Exception ex)
        {
            string code = ex switch
            {
                GoalpostRefusal refused => refused.Code,
                HandoffException refused => refused.Code,
                _ => "LOCAL_RECEIVER_FAILURE"
            };
            // Never echo private file content, machine paths or native exception text.
            Console.Error.WriteLine(JsonSerializer.Serialize(new
            {
                ok = false, error = code
            }));
            return code is "INVALID_OPERATION" or "INVALID_ARGUMENTS" or
                "INVALID_DIGEST" or "INVALID_ORIGINAL_NAME" or "EVIDENCE_ROOT_INVALID"
                ? 2 : 3;
        }
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        if ((args.Length - 1) % 2 != 0)
            throw new GoalpostRefusal("INVALID_ARGUMENTS");
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int index = 1; index < args.Length; index += 2)
        {
            if (!args[index].StartsWith("--", StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(args[index + 1]) ||
                !values.TryAdd(args[index], args[index + 1]))
                throw new GoalpostRefusal("INVALID_ARGUMENTS");
        }
        return values;
    }

    private static void Require(Dictionary<string, string> options, params string[] expected)
    {
        if (options.Count != expected.Length || expected.Any(k => !options.ContainsKey(k)))
            throw new GoalpostRefusal("INVALID_ARGUMENTS");
    }
}
