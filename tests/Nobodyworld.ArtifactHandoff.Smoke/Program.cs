using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Nobodyworld.ArtifactHandoff;

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("WINDOWS_REQUIRED: native validation must execute on the selected Windows host.");
    return 3;
}

string owned = Path.Combine(Path.GetTempPath(), "nw-handoff-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(owned);
int pass = 0;
int fail = 0;
try
{
    string file = Path.Combine(owned, "sample.zip");
    File.WriteAllBytes(file, [0x50, 0x4b, 0x03, 0x04, 0x00]);
    string digest = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file))).ToLowerInvariant();
    // Synthetic consumer output owned by this test, not copied commands or secrets.
    string runReport = Path.Combine(owned, "run-42-result.txt");
    File.WriteAllText(runReport, "Synthetic job result only.\n");
    string runSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(runReport))).ToLowerInvariant();

    Check("inspect valid", () =>
    {
        var spy = new SpyPresenter();
        var result = HandoffRunner.Run(HandoffOptions.Parse(["inspect", "--file", file, "--expected-sha256", digest]), spy);
        Assert(result.Status == "INSPECTED" && result.Artifact.Sha256 == digest && spy.Count == 0);
    });
    Check("external CLI inspect emits exact v1 JSON for run-owned output", () =>
    {
        var reply = RunActualCli(["inspect", "--file", runReport, "--expected-sha256", runSha]);
        Assert(reply.ExitCode == 0 && string.IsNullOrEmpty(reply.Stderr) &&
               !string.IsNullOrWhiteSpace(reply.Stdout) &&
               !reply.Stdout.Contains(runReport, StringComparison.OrdinalIgnoreCase));
        using var document = JsonDocument.Parse(reply.Stdout);
        var result = document.RootElement;
        var artifact = result.GetProperty("Artifact");
        Assert(result.GetProperty("SchemaVersion").GetInt32() == 1 &&
               result.GetProperty("Status").GetString() == "INSPECTED" &&
               artifact.GetProperty("Name").GetString() == "run-42-result.txt" &&
               artifact.GetProperty("Bytes").GetInt64() == new FileInfo(runReport).Length &&
               artifact.GetProperty("Sha256").GetString() == runSha &&
               artifact.GetProperty("LastWriteUtc").GetDateTime().Kind == DateTimeKind.Utc &&
               result.GetProperty("OriginRepo").ValueKind == JsonValueKind.Null &&
               result.GetProperty("RunId").ValueKind == JsonValueKind.Null);
    });
    Check("external CLI mismatched hash emits JSON refusal on stderr only", () =>
    {
        var reply = RunActualCli(["inspect", "--file", runReport,
                                  "--expected-sha256", new string('0', 64)]);
        Assert(reply.ExitCode == 3 && string.IsNullOrEmpty(reply.Stdout) &&
               !reply.Stderr.Contains(runReport, StringComparison.OrdinalIgnoreCase));
        using var document = JsonDocument.Parse(reply.Stderr);
        Assert(document.RootElement.GetProperty("ok").ValueKind == JsonValueKind.False &&
               document.RootElement.GetProperty("error").GetString() == "DIGEST_MISMATCH");
    });
    Check("external CLI present bad hash refuses before native selection", () =>
    {
        var reply = RunActualCli(["present", "--file", runReport,
                                  "--expected-sha256", new string('0', 64),
                                  "--origin-repo", "Nobodyworld/demo-consumer",
                                  "--run-id", "run-42"]);
        Assert(reply.ExitCode == 3 && string.IsNullOrEmpty(reply.Stdout) &&
               !reply.Stderr.Contains(runReport, StringComparison.OrdinalIgnoreCase));
        using var document = JsonDocument.Parse(reply.Stderr);
        Assert(document.RootElement.GetProperty("error").GetString() == "DIGEST_MISMATCH");
    });
    Check("external CLI rejects untrusted alternate-stream output path", () =>
    {
        var reply = RunActualCli(["inspect", "--file", runReport + ":untrusted"]);
        Assert(reply.ExitCode == 2 && string.IsNullOrEmpty(reply.Stdout));
        using var document = JsonDocument.Parse(reply.Stderr);
        Assert(document.RootElement.GetProperty("error").GetString() == "NONCANONICAL_PATH");
    });
    Check("external CLI inspect rejects caller-provided run identity", () =>
    {
        var reply = RunActualCli(["inspect", "--file", runReport, "--run-id", "run-42"]);
        Assert(reply.ExitCode == 2 && string.IsNullOrEmpty(reply.Stdout));
        using var document = JsonDocument.Parse(reply.Stderr);
        Assert(document.RootElement.GetProperty("error").GetString() == "INVALID_ARGUMENTS");
    });

    Check("present dispatches once", () =>
    {
        var spy = new SpyPresenter();
        var result = HandoffRunner.Run(HandoffOptions.Parse(["present", "--file", file,
            "--origin-repo", "Nobodyworld/example", "--run-id", "run-42"]), spy);
        Assert(result.Status == "EXPLORER_SELECTION_REQUESTED" && spy.Count == 1 &&
               spy.LastPath == file && result.OriginRepo == "Nobodyworld/example");
    });
    Check("digest mismatch never opens", () => Refused("DIGEST_MISMATCH", ["present", "--file", file,
        "--expected-sha256", new string('0', 64)]));
    Check("missing never opens", () => Refused("FILE_ACCESS_FAILED_OR_MISSING", ["present", "--file", Path.Combine(owned, "absent.zip")]));
    Check("relative path refused", () => Refused("ABSOLUTE_LOCAL_PATH_REQUIRED", ["present", "--file", "sample.zip"]));
    Check("ADS suffix refused before inspect", () => Refused("NONCANONICAL_PATH",
        ["inspect", "--file", file + ":hidden"]));
    Check("ADS stream type refused before Explorer", () => Refused("NONCANONICAL_PATH",
        ["present", "--file", file + ":hidden:$DATA"]));
    Check("ADS directory component refused", () => Refused("NONCANONICAL_PATH",
        ["present", "--file", Path.Combine(owned, "alias:stream", "sample.zip")]));
    Check("trailing dot filename refused", () => Refused("NONCANONICAL_PATH",
        ["present", "--file", file + "."]));
    Check("trailing space filename refused", () => Refused("NONCANONICAL_PATH",
        ["present", "--file", file + " "]));
    Check("trailing dot directory component refused", () => Refused("NONCANONICAL_PATH",
        ["present", "--file", Path.Combine(owned, "parent.", "sample.zip")]));
    Check("Win32 wildcard and pipe components refused", () =>
    {
        Refused("NONCANONICAL_PATH", ["present", "--file", file + "?"]);
        Refused("NONCANONICAL_PATH", ["present", "--file", Path.Combine(owned, "a|b.zip")]);
        Refused("NONCANONICAL_PATH", ["present", "--file", Path.Combine(owned, "a<b>.zip")]);
    });
    Check("DOS device aliases refused", () =>
    {
        Refused("NONCANONICAL_PATH", ["present", "--file", Path.Combine(owned, "CON.txt")]);
        Refused("NONCANONICAL_PATH", ["present", "--file", Path.Combine(owned, "LPT1.zip")]);
        Refused("NONCANONICAL_PATH", ["present", "--file", Path.Combine(owned, "COM¹.zip")]);
        Refused("NONCANONICAL_PATH", ["present", "--file", Path.Combine(owned, "aux", "sample.zip")]);
    });
    Check("ordinary dotfile remains admissible", () =>
    {
        string dotfile = Path.Combine(owned, ".inert.zip");
        File.WriteAllBytes(dotfile, [0x50, 0x4b, 0x03, 0x04, 0x00]);
        var spy = new SpyPresenter();
        var result = HandoffRunner.Run(HandoffOptions.Parse(["inspect", "--file", dotfile]), spy);
        Assert(result.Status == "INSPECTED" && result.Artifact.Name == ".inert.zip" && spy.Count == 0);
    });
    Check("UNC path refused", () => Refused("ABSOLUTE_LOCAL_PATH_REQUIRED", ["present", "--file", @"\\server\share\sample.zip"]));
    Check("directory refused", () => Refused("NOT_A_REGULAR_FILE", ["present", "--file", owned]));
    Check("invalid digest syntax", () => ParseRefused("INVALID_DIGEST", ["inspect", "--file", file, "--expected-sha256", "abc"]));
    Check("duplicate option", () => ParseRefused("INVALID_ARGUMENTS", ["present", "--file", file, "--file", file]));
    Check("inspect correlation refused", () => ParseRefused("INVALID_ARGUMENTS", ["inspect", "--file", file, "--run-id", "a"]));
    Check("invalid origin refused", () => ParseRefused("INVALID_ORIGIN_REPO", ["present", "--file", file, "--origin-repo", "bad origin"]));
    Check("changed content refused", () =>
    {
        File.AppendAllText(file, "changed");
        Refused("DIGEST_MISMATCH", ["present", "--file", file, "--expected-sha256", digest]);
    });
    Check("empty regular file accepted", () =>
    {
        string empty = Path.Combine(owned, "empty.txt");
        File.WriteAllBytes(empty, []);
        var result = HandoffRunner.Run(HandoffOptions.Parse(["inspect", "--file", empty]), new SpyPresenter());
        Assert(result.Artifact.Bytes == 0 && result.Artifact.Sha256.Length == 64);
    });

    // Symlink creation may require Developer Mode; exercise it when permitted.
    try
    {
        string link = Path.Combine(owned, "alias.zip");
        File.CreateSymbolicLink(link, file);
        Check("reparse file refused", () => Refused("REPARSE_PATH_REFUSED", ["present", "--file", link]));
    }
    catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.ComponentModel.Win32Exception)
    {
        Console.WriteLine("SKIP reparse file creation (requires native host permission)");
    }
}
finally
{
    // Delete only the directory uniquely created by this test run.
    Directory.Delete(owned, recursive: true);
}
Console.WriteLine($"PASS={pass} FAIL={fail}");
return fail == 0 ? 0 : 1;

void Check(string name, Action test)
{
    try { test(); pass++; Console.WriteLine($"PASS {name}"); }
    catch (Exception e) { fail++; Console.Error.WriteLine($"FAIL {name}: {e.GetType().Name} {e.Message}"); }
}

static void Assert(bool condition)
{
    if (!condition) throw new Exception("assertion failed");
}

// Test the actual production assembly in a bounded child process, not a fake
// presenter or synthetic JSON stub. No positive "present" is launched here.
static (int ExitCode, string Stdout, string Stderr) RunActualCli(string[] args)
{
    string assembly = typeof(HandoffRunner).Assembly.Location;
    string config = Path.Combine(AppContext.BaseDirectory,
        "Nobodyworld.ArtifactHandoff.Smoke.runtimeconfig.json");
    if (!File.Exists(assembly) || !File.Exists(config))
        throw new Exception("Required CLI assembly/runtime config not present.");

    var psi = new ProcessStartInfo("dotnet")
    {
        WorkingDirectory = AppContext.BaseDirectory,
        UseShellExecute = false,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        CreateNoWindow = true,
    };
    psi.ArgumentList.Add("exec");
    psi.ArgumentList.Add("--runtimeconfig");
    psi.ArgumentList.Add(config);
    psi.ArgumentList.Add(assembly);
    foreach (string argument in args) psi.ArgumentList.Add(argument);

    using var process = Process.Start(psi) ??
        throw new Exception("Could not launch production CLI.");
    var stdout = process.StandardOutput.ReadToEndAsync();
    var stderr = process.StandardError.ReadToEndAsync();
    if (!process.WaitForExit(15000))
    {
        process.Kill(entireProcessTree: true);
        throw new Exception("Production CLI did not exit within 15 seconds.");
    }
    return (process.ExitCode,
        stdout.GetAwaiter().GetResult().TrimEnd('\r', '\n'),
        stderr.GetAwaiter().GetResult().TrimEnd('\r', '\n'));
}

static void Refused(string code, string[] args)
{
    var spy = new SpyPresenter();
    try
    {
        HandoffRunner.Run(HandoffOptions.Parse(args), spy);
        throw new Exception("expected refusal");
    }
    catch (HandoffException e)
    {
        if (e.Code != code) throw new Exception($"expected {code}; got {e.Code}");
    }
    catch (IOException) when (code == "FILE_ACCESS_FAILED_OR_MISSING") { }
    Assert(spy.Count == 0);
}

static void ParseRefused(string code, string[] args)
{
    try
    {
        HandoffOptions.Parse(args);
        throw new Exception("expected refusal");
    }
    catch (HandoffException e)
    {
        if (e.Code != code) throw new Exception($"expected {code}; got {e.Code}");
    }
}

internal sealed class SpyPresenter : IArtifactPresenter
{
    public int Count { get; private set; }
    public string? LastPath { get; private set; }
    public void RequestSelection(string path) { Count++; LastPath = path; }
}
