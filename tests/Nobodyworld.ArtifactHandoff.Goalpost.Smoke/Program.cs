using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Nobodyworld.ArtifactHandoff;
using Nobodyworld.ArtifactHandoff.Goalpost;

if (!OperatingSystem.IsWindows() || args.Length != 2 || args[0] != "--root" ||
    !Path.IsPathFullyQualified(args[1]) || !Directory.Exists(args[1]))
{
    Console.Error.WriteLine("GOALPOST_TEST_ROOT_REQUIRED: --root EXISTING_WINDOWS_DIRECTORY");
    return 3;
}

string root = Path.Combine(args[1], "goalpost-smoke-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
string source = Path.Combine(root, "synthetic-report.txt");
byte[] content = Encoding.UTF8.GetBytes("Inert synthetic job output.\r\nUnicode: \u03B1 \u03B2\r\n");
File.WriteAllBytes(source, content);
string digest = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
int passed = 0;
int failed = 0;
GoalpostDelivery? fileDelivery = null;
GoalpostDelivery? streamDelivery = null;

Check("CLI file route persists and hashes independent bytes", () =>
{
    fileDelivery = GoalpostReceiver.ReceiveCliFile(root, source, digest);
    Assert(fileDelivery.Receipt.Status == "RECEIVED_VERIFIED" &&
           fileDelivery.Receipt.Route == "CLI_PATH" &&
           !fileDelivery.Receipt.OsFileDropEventObserved &&
           fileDelivery.Receipt.ExternalUpload == "NOT_ATTEMPTED" &&
           fileDelivery.Receipt.BrowserAttachment == "NOT_VERIFIED");
    Assert(File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(fileDelivery.ReceiptPath)!,
        GoalpostReceiver.PayloadName)).SequenceEqual(content));
});

Check("CLI file receipt re-verifies persisted bytes", () =>
{
    var receipt = GoalpostReceiver.VerifyStoredReceipt(fileDelivery!.ReceiptPath);
    Assert(receipt.Sha256 == digest && receipt.Bytes == content.Length &&
           receipt.StoredRelativePath == GoalpostReceiver.PayloadName);
});

Check("CLI byte-stream route persists the same independent bytes", () =>
{
    using var sourceBytes = new MemoryStream(content, writable: false);
    streamDelivery = GoalpostReceiver.ReceiveCliStream(root, sourceBytes,
        "synthetic-report.txt", digest);
    Assert(streamDelivery.Receipt.Route == "CLI_STREAM" &&
           streamDelivery.Receipt.Sha256 == digest &&
           !streamDelivery.Receipt.OsFileDropEventObserved &&
           File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(streamDelivery.ReceiptPath)!,
               GoalpostReceiver.PayloadName)).SequenceEqual(content));
});

Check("path and stream routes converge on same received content digest", () =>
{
    Assert(fileDelivery!.Receipt.Sha256 == streamDelivery!.Receipt.Sha256 &&
           fileDelivery.Receipt.Bytes == streamDelivery.Receipt.Bytes &&
           fileDelivery.Receipt.OriginalName == streamDelivery.Receipt.OriginalName);
});

Check("stored payload tampering invalidates goalpost receipt", () =>
{
    string payload = Path.Combine(Path.GetDirectoryName(streamDelivery!.ReceiptPath)!,
        GoalpostReceiver.PayloadName);
    File.AppendAllText(payload, "tampered");
    Refused("STORED_BYTES_MISMATCH",
        () => GoalpostReceiver.VerifyStoredReceipt(streamDelivery.ReceiptPath));
});

Check("file route refuses incorrect independent expected hash", () =>
{
    Refused("DIGEST_MISMATCH",
        () => GoalpostReceiver.ReceiveCliFile(root, source, new string('0', 64)));
});

Check("stream hash mismatch retains blocked receiver evidence", () =>
{
    var prior = Directory.GetDirectories(root, "goalpost-*").ToHashSet(
        StringComparer.OrdinalIgnoreCase);
    using var bytes = new MemoryStream(content, writable: false);
    Refused("DIGEST_MISMATCH",
        () => GoalpostReceiver.ReceiveCliStream(root, bytes,
            "synthetic-report.txt", new string('0', 64)));
    var failures = Directory.GetDirectories(root, "goalpost-*")
        .Where(dir => !prior.Contains(dir)).ToArray();
    Assert(failures.Length == 1 &&
           File.Exists(Path.Combine(failures[0], "failure.json")) &&
           !File.Exists(Path.Combine(failures[0], "receipt.json")));
});

Check("stream route refuses an unsafe path-like supplied filename", () =>
{
    using var bytes = new MemoryStream(content, writable: false);
    Refused("INVALID_ORIGINAL_NAME",
        () => GoalpostReceiver.ReceiveCliStream(root, bytes, "../secret.txt", digest));
});

Check("stream route refuses Win32 device alias filename", () =>
{
    using var bytes = new MemoryStream(content, writable: false);
    Refused("INVALID_ORIGINAL_NAME",
        () => GoalpostReceiver.ReceiveCliStream(root, bytes, "CON.txt", digest));
});

Check("UNC or device-style receipt path is refused before opening", () =>
{
    Refused("RECEIPT_NOT_ADMISSIBLE", () =>
        GoalpostReceiver.VerifyStoredReceipt(
            @"\\server.invalid\share\goalpost-11111111111111111111111111111111\receipt.json"));
    Refused("RECEIPT_NOT_ADMISSIBLE", () =>
        GoalpostReceiver.VerifyStoredReceipt(
            @"\\?\C:\Temp\goalpost-11111111111111111111111111111111\receipt.json"));
});

Check("a different receipt filename cannot masquerade as a Goalpost receipt", () =>
{
    string wrong = Path.Combine(Path.GetDirectoryName(fileDelivery!.ReceiptPath)!,
        "untrusted-receipt.json");
    Refused("RECEIPT_NOT_ADMISSIBLE", () =>
        GoalpostReceiver.VerifyStoredReceipt(wrong));
});

Check("non-goalpost directory is refused even before a receipt is read", () =>
{
    string wrong = Path.Combine(root, "foreign-folder", "receipt.json");
    Refused("RECEIPT_NOT_ADMISSIBLE", () =>
        GoalpostReceiver.VerifyStoredReceipt(wrong));
});

Check("forged FileDrop observation in a receipt is rejected", () =>
{
    string folder = Path.Combine(root, "goalpost-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(folder);
    File.WriteAllBytes(Path.Combine(folder, GoalpostReceiver.PayloadName), content);
    var forged = fileDelivery!.Receipt with
    {
        Route = "CLI_STREAM", OsFileDropEventObserved = true
    };
    string receipt = Path.Combine(folder, GoalpostReceiver.ReceiptName);
    File.WriteAllText(receipt, JsonSerializer.Serialize(forged));
    Refused("RECEIPT_INVALID", () =>
        GoalpostReceiver.VerifyStoredReceipt(receipt));
});

Check("stream original name refuses a trailing newline rather than trimming it", () =>
{
    using var bytes = new MemoryStream(content, writable: false);
    Refused("INVALID_ORIGINAL_NAME", () =>
        GoalpostReceiver.ReceiveCliStream(root, bytes, "synthetic-report.txt\n", digest));
});

Check("stream independent digest refuses a trailing newline", () =>
{
    using var bytes = new MemoryStream(content, writable: false);
    Refused("INVALID_DIGEST", () =>
        GoalpostReceiver.ReceiveCliStream(root, bytes, "synthetic-report.txt", digest + "\n"));
});

Check("actual CLI child process file-ingest returns bounded JSON receipt", () =>
{
    var reply = RunGoalpost(["ingest-file", "--root", root, "--file", source,
                             "--expected-sha256", digest]);
    Assert(reply.Exit == 0 && reply.Stderr.Length == 0);
    using var parsed = JsonDocument.Parse(reply.Stdout);
    var j = parsed.RootElement;
    Assert(j.GetProperty("Status").GetString() == "RECEIVED_VERIFIED" &&
           j.GetProperty("Route").GetString() == "CLI_PATH" &&
           j.GetProperty("Artifact").GetProperty("Sha256").GetString() == digest &&
           j.GetProperty("ExternalUpload").GetString() == "NOT_ATTEMPTED");
    string path = j.GetProperty("ReceiptPath").GetString()!;
    Assert(GoalpostReceiver.VerifyStoredReceipt(path).Sha256 == digest);
});

Check("actual CLI child process stdin-ingest consumes redirected bytes", () =>
{
    var reply = RunGoalpost(["ingest-stdin", "--root", root, "--name",
                             "synthetic-report.txt", "--expected-sha256", digest], content);
    Assert(reply.Exit == 0 && reply.Stderr.Length == 0);
    using var parsed = JsonDocument.Parse(reply.Stdout);
    var j = parsed.RootElement;
    Assert(j.GetProperty("Status").GetString() == "RECEIVED_VERIFIED" &&
           j.GetProperty("Route").GetString() == "CLI_STREAM" &&
           j.GetProperty("Artifact").GetProperty("Sha256").GetString() == digest);
    Assert(GoalpostReceiver.VerifyStoredReceipt(
        j.GetProperty("ReceiptPath").GetString()!).Bytes == content.Length);
});

Check("actual CLI verify reports persisted hash without ingesting again", () =>
{
    var reply = RunGoalpost(["verify", "--receipt", fileDelivery!.ReceiptPath]);
    Assert(reply.Exit == 0 && reply.Stderr.Length == 0);
    using var j = JsonDocument.Parse(reply.Stdout);
    Assert(j.RootElement.GetProperty("Status").GetString() == "STORED_BYTES_VERIFIED" &&
           j.RootElement.GetProperty("Sha256").GetString() == digest &&
           j.RootElement.GetProperty("ExternalUpload").GetString() == "NOT_ATTEMPTED");
});

Check("actual CLI bad hash blocks with structured error and no success stdout", () =>
{
    var reply = RunGoalpost(["ingest-file", "--root", root, "--file", source,
                             "--expected-sha256", new string('0', 64)]);
    Assert(reply.Exit == 3 && reply.Stdout.Length == 0);
    using var j = JsonDocument.Parse(reply.Stderr);
    Assert(j.RootElement.GetProperty("ok").ValueKind == JsonValueKind.False &&
           j.RootElement.GetProperty("error").GetString() == "DIGEST_MISMATCH");
});

Console.WriteLine($"GOALPOST_SMOKE=PASS={passed} FAIL={failed}");
Console.WriteLine($"GOALPOST_EVIDENCE={root}");
return failed == 0 ? 0 : 1;

void Check(string title, Action action)
{
    try { action(); passed++; Console.WriteLine("PASS " + title); }
    catch (Exception e)
    {
        failed++;
        Console.Error.WriteLine("FAIL " + title + ": " + e.GetType().Name);
    }
}

static void Assert(bool ok)
{
    if (!ok) throw new Exception("assertion failed");
}

static void Refused(string expectedCode, Action action)
{
    try { action(); throw new Exception("unexpected success"); }
    catch (GoalpostRefusal e) when (e.Code == expectedCode) { }
    catch (HandoffException e) when (e.Code == expectedCode) { }
}

static (int Exit, string Stdout, string Stderr) RunGoalpost(
    string[] arguments, byte[]? stdinBytes = null)
{
    string assembly = typeof(GoalpostReceiver).Assembly.Location;
    string config = Path.ChangeExtension(typeof(Program).Assembly.Location, ".runtimeconfig.json");
    if (!File.Exists(assembly) || !File.Exists(config))
        throw new Exception("Goalpost executable/runtimeconfig missing.");

    var start = new ProcessStartInfo("dotnet")
    {
        WorkingDirectory = AppContext.BaseDirectory,
        UseShellExecute = false,
        RedirectStandardInput = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        CreateNoWindow = true
    };
    start.ArgumentList.Add("exec");
    start.ArgumentList.Add("--runtimeconfig");
    start.ArgumentList.Add(config);
    start.ArgumentList.Add(assembly);
    foreach (string arg in arguments) start.ArgumentList.Add(arg);

    using var process = Process.Start(start) ??
        throw new Exception("Goalpost child could not start.");
    Task<string> stdout = process.StandardOutput.ReadToEndAsync();
    Task<string> stderr = process.StandardError.ReadToEndAsync();
    if (stdinBytes is not null)
        process.StandardInput.BaseStream.Write(stdinBytes);
    process.StandardInput.Close();
    if (!process.WaitForExit(15000))
    {
        process.Kill(entireProcessTree: true);
        throw new Exception("Goalpost child timeout.");
    }
    return (process.ExitCode, stdout.GetAwaiter().GetResult().Trim(),
        stderr.GetAwaiter().GetResult().Trim());
}
