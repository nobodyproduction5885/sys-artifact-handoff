using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Nobodyworld.ArtifactHandoff;

public sealed class HandoffException(string code, int exitCode) : Exception(code)
{
    public string Code { get; } = code;
    public int ExitCode { get; } = exitCode;
}

public sealed record HandoffOptions(
    string Operation,
    string File,
    string? ExpectedSha256,
    string? OriginRepo,
    string? RunId)
{
    public static HandoffOptions Parse(string[] args)
    {
        if (args.Length == 0 || args[0] is not ("inspect" or "present"))
            throw new HandoffException("INVALID_OPERATION", 2);

        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i += 2)
        {
            if (i + 1 >= args.Length || !args[i].StartsWith("--", StringComparison.Ordinal))
                throw new HandoffException("INVALID_ARGUMENTS", 2);

            var key = args[i];
            if (key is not ("--file" or "--expected-sha256" or "--origin-repo" or "--run-id") ||
                !values.TryAdd(key, args[i + 1]))
                throw new HandoffException("INVALID_ARGUMENTS", 2);
        }

        if (!values.TryGetValue("--file", out var file) || string.IsNullOrWhiteSpace(file))
            throw new HandoffException("FILE_REQUIRED", 2);

        values.TryGetValue("--expected-sha256", out var digest);
        values.TryGetValue("--origin-repo", out var origin);
        values.TryGetValue("--run-id", out var runId);
        if (digest is not null && !Regex.IsMatch(digest, "^[0-9a-fA-F]{64}$", RegexOptions.CultureInvariant))
            throw new HandoffException("INVALID_DIGEST", 2);

        if (args[0] == "inspect" && (origin is not null || runId is not null))
            throw new HandoffException("INVALID_ARGUMENTS", 2);

        if (origin is not null &&
            (origin.Length > 200 || !Regex.IsMatch(origin, "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", RegexOptions.CultureInvariant)))
            throw new HandoffException("INVALID_ORIGIN_REPO", 2);

        if (runId is not null && (runId.Length is < 1 or > 128 ||
            !Regex.IsMatch(runId, "^[A-Za-z0-9_.:-]+$", RegexOptions.CultureInvariant)))
            throw new HandoffException("INVALID_RUN_ID", 2);

        return new HandoffOptions(args[0], file, digest, origin, runId);
    }
}

public sealed record ArtifactSnapshot(
    string Name,
    long Bytes,
    string Sha256,
    DateTime LastWriteUtc);

public sealed record HandoffResult(
    int SchemaVersion,
    string Status,
    ArtifactSnapshot Artifact,
    string? OriginRepo,
    string? RunId);

public interface IArtifactPresenter
{
    void RequestSelection(string verifiedAbsolutePath);
}

public static class HandoffRunner
{
    // Initial deterministic safety limit, not a claim about the target site's upload cap.
    public const long MaxFileBytes = 512L * 1024 * 1024;

    public static HandoffResult Run(HandoffOptions options, IArtifactPresenter presenter)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(presenter);

        string path = ValidatePath(options.File);
        ArtifactSnapshot snapshot = ReadSnapshot(path, options.ExpectedSha256);
        if (options.Operation == "present")
        {
            // Recheck immediately before requesting the native UI action.
            var current = ReadSnapshot(path, snapshot.Sha256);
            if (current.Bytes != snapshot.Bytes || current.LastWriteUtc != snapshot.LastWriteUtc)
                throw new HandoffException("SOURCE_CHANGED", 3);
            presenter.RequestSelection(path);
        }
        else if (options.Operation != "inspect")
        {
            throw new HandoffException("INVALID_OPERATION", 2);
        }

        return new HandoffResult(
            1,
            options.Operation == "present" ? "EXPLORER_SELECTION_REQUESTED" : "INSPECTED",
            snapshot,
            options.OriginRepo,
            options.RunId);
    }

    private static string ValidatePath(string supplied)
    {
        string path = ValidateLocation(supplied);
        var attributes = File.GetAttributes(path);
        if ((attributes & FileAttributes.Directory) != 0)
            throw new HandoffException("NOT_A_REGULAR_FILE", 3);
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new HandoffException("REPARSE_PATH_REFUSED", 3);
        return path;
    }

    internal static string ValidateLocation(string supplied)
    {
        if (!OperatingSystem.IsWindows())
            throw new HandoffException("WINDOWS_REQUIRED", 3);

        if (string.IsNullOrWhiteSpace(supplied) || supplied.Any(char.IsControl) ||
            supplied.Contains('/') || supplied.Contains('"') ||
            !Regex.IsMatch(supplied, @"^[A-Za-z]:\\", RegexOptions.CultureInvariant))
            throw new HandoffException("ABSOLUTE_LOCAL_PATH_REQUIRED", 2);

        var parts = supplied[3..].Split('\\');
        // Win32 aliases are not unambiguous regular file paths. Reject ADS,
        // reserved punctuation, trailing-dot/space aliases and DOS devices
        // before asking the filesystem or Windows Shell to resolve a name.
        if (parts.Length == 0 || parts.Any(part =>
                part is "" or "." or ".." ||
                part.EndsWith(' ') || part.EndsWith('.') ||
                part.IndexOfAny([':', '<', '>', '|', '?', '*']) >= 0 ||
                Regex.IsMatch(part,
                    @"^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)",
                    RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)))
            throw new HandoffException("NONCANONICAL_PATH", 2);

        string path = Path.GetFullPath(supplied);
        // Forbid ambiguous aliases and any normalization of the caller's exact path.
        if (!string.Equals(path, supplied, StringComparison.OrdinalIgnoreCase))
            throw new HandoffException("NONCANONICAL_PATH", 2);

        var drive = new DriveInfo(Path.GetPathRoot(path)!);
        if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
            throw new HandoffException("LOCAL_FIXED_DRIVE_REQUIRED", 3);

        var parent = new DirectoryInfo(Path.GetDirectoryName(path)!);
        for (DirectoryInfo? cursor = parent; cursor is not null; cursor = cursor.Parent)
        {
            if ((cursor.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new HandoffException("REPARSE_PATH_REFUSED", 3);
        }

        return path;
    }

    private static ArtifactSnapshot ReadSnapshot(string path, string? expectedDigest)
    {
        // A read-only shared handle rejects overlapping incompatible writer opens.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 131072, options: FileOptions.SequentialScan);
        long size = stream.Length;
        if (size > MaxFileBytes)
            throw new HandoffException("FILE_TOO_LARGE", 3);

        DateTime before = File.GetLastWriteTimeUtc(path);
        string sha = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        DateTime after = File.GetLastWriteTimeUtc(path);
        if (size != stream.Length || before != after)
            throw new HandoffException("SOURCE_CHANGED", 3);

        if (expectedDigest is not null && !string.Equals(sha, expectedDigest, StringComparison.OrdinalIgnoreCase))
            throw new HandoffException("DIGEST_MISMATCH", 3);

        return new ArtifactSnapshot(Path.GetFileName(path), size, sha, after);
    }
}

public sealed class WindowsExplorerPresenter : IArtifactPresenter
{
    // Microsoft SHOpenFolderAndSelectItems documents cidl=0 as selecting the
    // fully qualified item PIDL in its parent folder.
    private const uint CoinitApartmentThreaded = 0x2;

    public void RequestSelection(string verifiedAbsolutePath)
    {
        // The Shell API can only present in the interactive desktop session.
        if (!OperatingSystem.IsWindows() || !Environment.UserInteractive ||
            Process.GetCurrentProcess().SessionId == 0)
            throw new HandoffException("INTERACTIVE_SESSION_REQUIRED", 3);

        int init = CoInitializeEx(IntPtr.Zero, CoinitApartmentThreaded);
        if (init < 0)
            throw new HandoffException("EXPLORER_LAUNCH_FAILED", 4);

        IntPtr itemPidl = IntPtr.Zero;
        try
        {
            int parse = SHParseDisplayName(verifiedAbsolutePath, IntPtr.Zero,
                out itemPidl, 0, out _);
            if (parse < 0 || itemPidl == IntPtr.Zero)
                throw new HandoffException("EXPLORER_LAUNCH_FAILED", 4);

            int opened = SHOpenFolderAndSelectItems(itemPidl, 0, IntPtr.Zero, 0);
            if (opened < 0)
                throw new HandoffException("EXPLORER_LAUNCH_FAILED", 4);
        }
        finally
        {
            if (itemPidl != IntPtr.Zero)
                Marshal.FreeCoTaskMem(itemPidl);
            CoUninitialize();
        }
    }

    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern int CoInitializeEx(IntPtr pvReserved, uint coInit);

    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern void CoUninitialize();

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHParseDisplayName(
        [MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr bindingContext,
        out IntPtr itemPidl, uint attributesIn, out uint attributesOut);

    [DllImport("shell32.dll", ExactSpelling = true)]
    private static extern int SHOpenFolderAndSelectItems(
        IntPtr itemPidl, uint childCount, IntPtr children, uint flags);
}
