using System.Globalization;
using System.Runtime.Versioning;

namespace Nobodyworld.ArtifactHandoff;

internal static class MultipartCommand
{
    internal const string Usage =
        "multipart-preview|multipart-pack --manifest FILE --manifest-sha256 HEX (--files-root DIR | --archive ZIP --archive-sha256 HEX) [--cap BYTES]\n" +
        "multipart-pack also requires --approved-selection HEX --output-root EXISTING_DIR\n" +
        "multipart-verify|multipart-reconstruct --index FILE --index-sha256 HEX --approved-selection HEX [reconstruct: --destination NEW_DIR]";

    [SupportedOSPlatform("windows")]
    internal static object Run(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        if (args.Length % 2 == 0) throw Syntax();
        for (int i = 1; i < args.Length; i += 2)
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || !options.TryAdd(args[i], args[i + 1])) throw Syntax();
        string? Take(string key) => options.Remove(key, out string? value) ? value : null;
        string Need(string key) => Take(key) ?? throw Syntax();
        void End() { if (options.Count != 0) throw Syntax(); }

        string verb = args[0];
        if (verb is "multipart-preview" or "multipart-pack")
        {
            long cap = MultipartPlanner.DefaultMaxPartBytes;
            if (Take("--cap") is string n && !long.TryParse(n, NumberStyles.None, CultureInfo.InvariantCulture, out cap))
                throw Syntax();
            var input = new MultipartInput(Need("--manifest"), Need("--manifest-sha256"), Take("--files-root"),
                Take("--archive"), Take("--archive-sha256"), cap);
            if (verb == "multipart-preview") { End(); return MultipartSet.Preview(input); }
            string approval = Need("--approved-selection"), root = Need("--output-root");
            End();
            return MultipartSet.Pack(input, approval, root);
        }
        if (verb is "multipart-verify" or "multipart-reconstruct")
        {
            string index = Need("--index"), hash = Need("--index-sha256"), approval = Need("--approved-selection");
            string? destination = verb == "multipart-reconstruct" ? Need("--destination") : null;
            End();
            var result = destination == null ? MultipartSet.Verify(index, hash, approval) :
                MultipartSet.Reconstruct(index, hash, approval, destination);
            return new { SchemaVersion = 1, Status = destination == null ? "VERIFIED_LOCAL_SET" : "RECONSTRUCTED_VERIFIED",
                result.SelectionSha256, IndexSha256 = hash, Members = result.Selection.Members.Count,
                Parts = result.Parts.Count, Bytes = result.Selection.Members.Sum(m => m.Bytes), BrowserUpload = "NOT_VERIFIED" };
        }
        throw Syntax();
    }
    private static HandoffException Syntax() => new("INVALID_MULTIPART_ARGUMENTS", 2);
}
