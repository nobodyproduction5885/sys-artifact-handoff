using System.Text.Json;

namespace Nobodyworld.ArtifactHandoff;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length == 1 && (args[0] is "--help" or "-h"))
        {
            Console.WriteLine("nw-artifact-handoff inspect|present --file C:\\path\\artifact.zip [--expected-sha256 64HEX] [--origin-repo owner/name] [--run-id ID]");
            Console.WriteLine(MultipartCommand.Usage);
            Console.WriteLine("inspect is read-only; present only requests Explorer selection in the current interactive Windows session.");
            return 0;
        }

        try
        {
            if (args.Length > 0 && args[0].StartsWith("multipart-", StringComparison.Ordinal))
            {
                if (!OperatingSystem.IsWindows()) throw new HandoffException("WINDOWS_REQUIRED", 3);
                Console.WriteLine(JsonSerializer.Serialize(MultipartCommand.Run(args)));
                return 0;
            }
            var input = HandoffOptions.Parse(args);
            var result = HandoffRunner.Run(input, new WindowsExplorerPresenter());
            Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions));
            return 0;
        }
        catch (HandoffException ex)
        {
            Console.Error.WriteLine(JsonSerializer.Serialize(new { ok = false, error = ex.Code }, JsonOptions));
            return ex.ExitCode;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or OverflowException)
        {
            Console.Error.WriteLine("{\"ok\":false,\"error\":\"MULTIPART_INVALID_DATA\"}");
            return 3;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // Never echo the absolute private file path or OS exception text.
            Console.Error.WriteLine("{\"ok\":false,\"error\":\"FILE_ACCESS_FAILED\"}");
            return 3;
        }
    }

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };
}
