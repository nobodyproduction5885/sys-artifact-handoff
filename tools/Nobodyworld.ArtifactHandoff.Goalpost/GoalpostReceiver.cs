using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Nobodyworld.ArtifactHandoff;

namespace Nobodyworld.ArtifactHandoff.Goalpost;

/// <summary>Private test-only evidence of bytes actually copied into an owned receiver.</summary>
public sealed record GoalpostReceipt(
    int SchemaVersion, string Status, string Route, string OriginalName,
    long Bytes, string Sha256, string StoredRelativePath, DateTime ReceivedAtUtc,
    bool OsFileDropEventObserved, string ExternalUpload, string BrowserAttachment);

public sealed record GoalpostDelivery(GoalpostReceipt Receipt, string ReceiptPath);

public sealed class GoalpostRefusal(string code) : Exception(code)
{
    public string Code { get; } = code;
}

public static class GoalpostReceiver
{
    public const string PayloadName = "payload.bin";
    public const string ReceiptName = "receipt.json";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly Regex SafeName = new(
        @"^[A-Za-z0-9_. -]{1,128}\z", RegexOptions.CultureInvariant);
    private static readonly Regex DosDevice = new(
        @"^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    /// <summary>Trusted caller invokes this with an independently expected SHA-256.</summary>
    public static GoalpostDelivery ReceiveCliFile(string evidenceRoot, string file, string expectedSha256)
        => ReceiveFile(evidenceRoot, file, expectedSha256, "CLI_PATH", false);

    /// <summary>Accept a bounded byte stream, representing a separate producer or router.</summary>
    public static GoalpostDelivery ReceiveCliStream(string evidenceRoot, Stream input,
        string originalName, string expectedSha256)
    {
        ArgumentNullException.ThrowIfNull(input);
        return Receive(evidenceRoot, input, originalName, expectedSha256, "CLI_STREAM",
            osFileDropObserved: false, validateSourceAfterCopy: null);
    }

    /// <summary>Only a WinForms DragDrop event may mark this route.</summary>
    internal static GoalpostDelivery ReceiveOsDrop(string evidenceRoot, string file, string? expectedSha256)
        => ReceiveFile(evidenceRoot, file, expectedSha256, "OS_FILE_DROP", true);

    private static GoalpostDelivery ReceiveFile(string evidenceRoot, string file,
        string? expectedSha256, string route, bool osFileDropObserved)
    {
        if (expectedSha256 is not null) ValidateDigest(expectedSha256);
        // Reuse the product's exact fixed-drive, reparse, namespace and SHA admission.
        var before = HandoffRunner.Run(
            new HandoffOptions("inspect", file, expectedSha256, null, null),
            new NeverPresent()).Artifact;

        using var source = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Receive(evidenceRoot, source, before.Name, before.Sha256, route,
            osFileDropObserved, () =>
            {
                var after = HandoffRunner.Run(
                    new HandoffOptions("inspect", file, before.Sha256, null, null),
                    new NeverPresent()).Artifact;
                if (after.Bytes != before.Bytes || after.LastWriteUtc != before.LastWriteUtc)
                    throw new GoalpostRefusal("SOURCE_CHANGED");
            });
    }

    private static GoalpostDelivery Receive(string evidenceRoot, Stream input, string originalName,
        string expectedSha256, string route, bool osFileDropObserved,
        Action? validateSourceAfterCopy)
    {
        ValidateDigest(expectedSha256);
        ValidateName(originalName);
        if (input.CanSeek && input.Length - input.Position > HandoffRunner.MaxFileBytes)
            throw new GoalpostRefusal("FILE_TOO_LARGE");

        string root = ValidateEvidenceRoot(evidenceRoot);
        string run = Path.Combine(root, "goalpost-" + Guid.NewGuid().ToString("N"));
        if (Directory.Exists(run) || File.Exists(run))
            throw new GoalpostRefusal("EVIDENCE_COLLISION");
        Directory.CreateDirectory(run);
        try
        {
            string payloadPath = Path.Combine(run, PayloadName);
            long bytes = 0;
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using (var output = new FileStream(payloadPath, FileMode.CreateNew,
                FileAccess.Write, FileShare.None))
            {
                byte[] buffer = new byte[131072];
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) != 0)
                {
                    bytes += read;
                    if (bytes > HandoffRunner.MaxFileBytes)
                        throw new GoalpostRefusal("FILE_TOO_LARGE");
                    hasher.AppendData(buffer, 0, read);
                    output.Write(buffer, 0, read);
                }
                output.Flush(flushToDisk: true);
            }

            string receivedSha256 = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            if (!string.Equals(receivedSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                throw new GoalpostRefusal("DIGEST_MISMATCH");

            validateSourceAfterCopy?.Invoke();

            // This second disk read proves bytes persist in the receiving run directory.
            var stored = HandoffRunner.Run(new HandoffOptions("inspect", payloadPath,
                expectedSha256, null, null), new NeverPresent()).Artifact;
            if (stored.Bytes != bytes)
                throw new GoalpostRefusal("STORED_BYTES_MISMATCH");

            var receipt = new GoalpostReceipt(1, "RECEIVED_VERIFIED", route,
                originalName, bytes, receivedSha256, PayloadName, DateTime.UtcNow,
                osFileDropObserved, "NOT_ATTEMPTED", "NOT_VERIFIED");
            string receiptPath = Path.Combine(run, ReceiptName);
            File.WriteAllText(receiptPath, JsonSerializer.Serialize(receipt, JsonOptions) + "\n",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return new GoalpostDelivery(receipt, receiptPath);
        }
        catch (Exception ex)
        {
            string code = ex switch
            {
                GoalpostRefusal rejection => rejection.Code,
                HandoffException rejection => rejection.Code,
                _ => "LOCAL_INGEST_FAILURE"
            };
            // Failure evidence remains owned and private. Never silently delete a partial copy.
            File.WriteAllText(Path.Combine(run, "failure.json"),
                JsonSerializer.Serialize(new { SchemaVersion = 1, Status = "BLOCKED",
                    Route = route, Error = code }, JsonOptions) + "\n",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            throw;
        }
    }

    /// <summary>Verify persisted bytes. This is not a signed external-ingester acknowledgement.</summary>
    public static GoalpostReceipt VerifyStoredReceipt(string receiptPath)
    {
        // A verify request can originate outside this tool. Reject network/device,
        // alternate-path and non-Goalpost receipt aliases before opening anything.
        if (string.IsNullOrWhiteSpace(receiptPath) ||
            !Regex.IsMatch(receiptPath, @"^[A-Za-z]:\\", RegexOptions.CultureInvariant) ||
            !Path.IsPathFullyQualified(receiptPath) ||
            receiptPath.Contains('/') || receiptPath.Any(char.IsControl))
            throw new GoalpostRefusal("RECEIPT_NOT_ADMISSIBLE");
        string canonical = Path.GetFullPath(receiptPath);
        string? runDirectory = Path.GetDirectoryName(canonical);
        if (!string.Equals(canonical, receiptPath, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFileName(canonical), ReceiptName, StringComparison.Ordinal) ||
            runDirectory is null ||
            !Regex.IsMatch(Path.GetFileName(runDirectory),
                @"^goalpost-[a-f0-9]{32}\z", RegexOptions.CultureInvariant))
            throw new GoalpostRefusal("RECEIPT_NOT_ADMISSIBLE");
        var drive = new DriveInfo(Path.GetPathRoot(canonical)!);
        if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
            throw new GoalpostRefusal("RECEIPT_NOT_ADMISSIBLE");
        if (!File.Exists(canonical))
            throw new GoalpostRefusal("RECEIPT_NOT_FOUND");
        var receiptFile = new FileInfo(canonical);
        if ((receiptFile.Attributes & FileAttributes.ReparsePoint) != 0 ||
            receiptFile.Length is <= 0 or > 8192)
            throw new GoalpostRefusal("RECEIPT_NOT_ADMISSIBLE");
        try
        {
            // Enforce the same reparse-ancestor and canonical Windows namespace
            // admission used for the stored payload, without opening Explorer.
            HandoffRunner.Run(new HandoffOptions("inspect", canonical, null, null, null),
                new NeverPresent());
        }
        catch (HandoffException)
        {
            throw new GoalpostRefusal("RECEIPT_NOT_ADMISSIBLE");
        }

        GoalpostReceipt? receipt;
        try
        {
            receipt = JsonSerializer.Deserialize<GoalpostReceipt>(File.ReadAllText(canonical));
        }
        catch (JsonException)
        {
            throw new GoalpostRefusal("RECEIPT_INVALID");
        }
        if (receipt is null || receipt.SchemaVersion != 1 ||
            receipt.Status != "RECEIVED_VERIFIED" ||
            receipt.Route is not ("CLI_PATH" or "CLI_STREAM" or "OS_FILE_DROP") ||
            receipt.OsFileDropEventObserved != (receipt.Route == "OS_FILE_DROP") ||
            receipt.StoredRelativePath != PayloadName ||
            receipt.ExternalUpload != "NOT_ATTEMPTED" ||
            receipt.BrowserAttachment != "NOT_VERIFIED")
            throw new GoalpostRefusal("RECEIPT_INVALID");
        ValidateName(receipt.OriginalName);
        ValidateDigest(receipt.Sha256);

        string payload = Path.Combine(runDirectory, PayloadName);
        try
        {
            var observed = HandoffRunner.Run(
                new HandoffOptions("inspect", payload, receipt.Sha256, null, null),
                new NeverPresent()).Artifact;
            if (observed.Bytes != receipt.Bytes)
                throw new GoalpostRefusal("STORED_BYTES_MISMATCH");
        }
        catch (HandoffException)
        {
            throw new GoalpostRefusal("STORED_BYTES_MISMATCH");
        }
        return receipt;
    }

    private static string ValidateEvidenceRoot(string supplied)
    {
        if (string.IsNullOrWhiteSpace(supplied) || !Path.IsPathFullyQualified(supplied) ||
            !Regex.IsMatch(supplied, @"^[A-Za-z]:\\", RegexOptions.CultureInvariant) ||
            supplied.Contains('/') || supplied.Any(char.IsControl))
            throw new GoalpostRefusal("EVIDENCE_ROOT_INVALID");
        string absolute = Path.GetFullPath(supplied);
        if (!string.Equals(absolute.TrimEnd('\\'), supplied.TrimEnd('\\'),
            StringComparison.OrdinalIgnoreCase) || !Directory.Exists(absolute))
            throw new GoalpostRefusal("EVIDENCE_ROOT_INVALID");
        var drive = new DriveInfo(Path.GetPathRoot(absolute)!);
        if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
            throw new GoalpostRefusal("EVIDENCE_ROOT_INVALID");
        for (DirectoryInfo? cursor = new DirectoryInfo(absolute); cursor is not null;
            cursor = cursor.Parent)
        {
            if ((cursor.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new GoalpostRefusal("EVIDENCE_ROOT_REPARSE");
        }
        return absolute;
    }

    private static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || !SafeName.IsMatch(name) ||
            name is "." or ".." || name.EndsWith(' ') || name.EndsWith('.') ||
            DosDevice.IsMatch(name))
            throw new GoalpostRefusal("INVALID_ORIGINAL_NAME");
    }

    private static void ValidateDigest(string digest)
    {
        if (digest is null || !Regex.IsMatch(digest, @"^[a-fA-F0-9]{64}\z",
            RegexOptions.CultureInvariant))
            throw new GoalpostRefusal("INVALID_DIGEST");
    }

    private sealed class NeverPresent : IArtifactPresenter
    {
        public void RequestSelection(string _) =>
            throw new GoalpostRefusal("PRESENTATION_FORBIDDEN_IN_GOALPOST");
    }
}
