using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using Nobodyworld.ArtifactHandoff.Outbox;

internal static class PrivateClipboard
{
    internal static int Run(string root)
    {
        if (!Path.IsPathFullyQualified(root) || !Directory.Exists(root) || Directory.EnumerateFileSystemEntries(root).Any()) return 3;
        IntPtr original = GetProcessWindowStation();
        string originalName = Name(original);
        IntPtr station = IntPtr.Zero;
        IntPtr desktop = IntPtr.Zero;
        var passed = new List<string>();
        string? failure = null;
        try
        {
            void Require(bool condition, string label)
            {
                if (!condition) throw new InvalidOperationException(label);
                passed.Add(label);
            }
            // Windows reserves caller-supplied station names for administrators. Ask
            // for a system-assigned name with CREATE_ONLY: an existing station must fail.
            using var identity = WindowsIdentity.GetCurrent();
            var sd = new RawSecurityDescriptor($"D:P(A;OICI;GA;;;{identity.User!.Value})(A;OICI;GA;;;SY)");
            byte[] bytes = new byte[sd.BinaryLength];
            sd.GetBinaryForm(bytes, 0);
            var descriptor = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                var security = new SecurityAttributes { Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor.AddrOfPinnedObject() };
                station = CreateWindowStationW(null, 1, 0x12F, ref security);
                if (station == IntPtr.Zero) throw new InvalidOperationException("PRIVATE_CREATE_ONLY_WIN32_" + Marshal.GetLastWin32Error());
            }
            finally { descriptor.Free(); }
            string name = Name(station);
            Require(originalName.Length > 0 && name.Length > 0 && station != original &&
                !StringComparer.OrdinalIgnoreCase.Equals(name, originalName) &&
                !StringComparer.OrdinalIgnoreCase.Equals(name, "WinSta0"), "unique private window station");
            Require(SetProcessWindowStation(station) && Name(GetProcessWindowStation()) == name, "process station ownership");
            desktop = CreateDesktopW("test", IntPtr.Zero, IntPtr.Zero, 0, 0x000F01FF, IntPtr.Zero);
            Require(desktop != IntPtr.Zero, "private desktop created");
            var worker = new Thread(() =>
            {
                try
                {
                    Require(SetThreadDesktop(desktop) && Name(GetThreadDesktop(GetCurrentThreadId())) == "test" &&
                        Name(GetProcessWindowStation()) == name, "exact station and desktop on STA worker");
                    const string message = "Reviewed output · café 水";
                    var local = new OutboxStore(root);
                    string path = Path.Combine(root, "reviewed.zip");
                    using (var zip = ZipFile.Open(path, ZipArchiveMode.Create))
                    {
                        using (var w = new StreamWriter(zip.CreateEntry("manifest.json").Open(), new UTF8Encoding(false)))
                            w.Write(JsonSerializer.Serialize(new { SchemaVersion = 1, Kind = "CHAT_EVIDENCE_PACKET",
                                SelectionPolicy = "EXPLICIT_FILES_ONLY_NO_RECURSION", ContextKey = "clipboard", ContextLabel = "Private clipboard",
                                OriginRepo = "Nobodyworld/sys-artifact-handoff", RunId = "owned-native",
                                ExecutionEntries = new[] { "powershell/output.txt" } }));
                        using var output = new StreamWriter(zip.CreateEntry("powershell/output.txt").Open(), new UTF8Encoding(false));
                        output.Write(message);
                    }
                    string sha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
                    var item = local.Enqueue(new(root, path, sha, "clipboard", "Private clipboard", null,
                        "Nobodyworld/sys-artifact-handoff", "owned-native", DateTime.UtcNow.AddSeconds(-2)));
                    var actions = new OutboxLocalActions(local, new WindowsOutboxClipboard());
                    var first = actions.CopyOutput(item.Id);
                    Require(IsClipboardFormatAvailable(13) && Clipboard.GetText(TextDataFormat.UnicodeText) == message,
                        "native Unicode text equals reviewed packet output");
                    var second = actions.CopyAttachment(item.Id);
                    Require(IsClipboardFormatAvailable(15) && OpenClipboard(IntPtr.Zero), "native CF_HDROP available");
                    string received;
                    try
                    {
                        IntPtr data = GetClipboardData(15);
                        var buffer = new StringBuilder(32768);
                        Require(data != IntPtr.Zero && DragQueryFileW(data, uint.MaxValue, null, 0) == 1 &&
                            DragQueryFileW(data, 0, buffer, (uint)buffer.Capacity) > 0, "receiver observed one native file");
                        received = buffer.ToString();
                    }
                    finally { CloseClipboard(); }
                    Require(received == path && Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(received))) == sha,
                        "controlled receiver independently verified original bytes");
                    var reopened = new OutboxStore(root);
                    Require(first.FirstHandledUtc != null && first.FirstHandledUtc == second.FirstHandledUtc &&
                        reopened.Find(item.Id).FirstHandledUtc == first.FirstHandledUtc, "first handling survives reopen and retry");
                    reopened.MarkUnread(item.Id);
                    Require(new OutboxStore(root).Find(item.Id).FirstHandledUtc == null, "Mark Unread persists");
                    File.AppendAllText(path, "tampered test fixture");
                    bool denied = false;
                    try { actions.CopyAttachment(item.Id); } catch (OutboxRefusal e) { denied = e.Code == "DIGEST_MISMATCH"; }
                    Require(denied && reopened.Find(item.Id).FirstHandledUtc == null, "changed source refuses before local handling");
                }
                catch (Exception e) { failure = e.GetType().Name + ": " + e.Message; }
            });
            worker.SetApartmentState(ApartmentState.STA);
            worker.Start();
            if (!worker.Join(20000))
            {
                File.WriteAllText(Path.Combine(root, "native-clipboard.json"),
                    """{"Status":"BLOCKED","Failure":"PRIVATE_WORKER_TIMEOUT"}""");
                // End this fixture while its process still owns only the private station.
                Environment.Exit(3);
            }
        }
        catch (Exception e) { failure = e.GetType().Name + ": " + e.Message; }
        finally
        {
            // Only the process association changes. Neither desktop is switched onto the display.
            if (GetProcessWindowStation() != original) SetProcessWindowStation(original);
            if (desktop != IntPtr.Zero) CloseDesktop(desktop);
            if (station != IntPtr.Zero) CloseWindowStation(station);
        }
        var result = new { Status = failure == null ? "PASS" : "BLOCKED", Checks = passed, Failure = failure,
            OutboxAssemblySha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(typeof(OutboxStore).Assembly.Location))),
            BrowserUpload = "NOT_VERIFIED", PhysicalDrag = "NOT_RUN" };
        string json = JsonSerializer.Serialize(result);
        File.WriteAllText(Path.Combine(root, "native-clipboard.json"), json);
        Console.WriteLine(json);
        return failure == null ? 0 : 3;
    }

    private static string Name(IntPtr handle)
    {
        var text = new StringBuilder(256);
        return GetUserObjectInformationW(handle, 2, text, (uint)(text.Capacity * 2), out _) ? text.ToString() : "";
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Size; public IntPtr Descriptor; public int Inherit; }
    [DllImport("user32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern IntPtr CreateWindowStationW(string? name, uint flags, uint access, ref SecurityAttributes security);
    [DllImport("user32.dll")] static extern bool SetProcessWindowStation(IntPtr station);
    [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll")] static extern bool CloseWindowStation(IntPtr station);
    [DllImport("user32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr mode, uint flags, uint access, IntPtr security);
    [DllImport("user32.dll")] static extern bool SetThreadDesktop(IntPtr desktop);
    [DllImport("user32.dll")] static extern IntPtr GetThreadDesktop(uint id);
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern bool GetUserObjectInformationW(IntPtr h, int index, StringBuilder info, uint length, out uint needed);
    [DllImport("user32.dll")] static extern bool IsClipboardFormatAvailable(uint format);
    [DllImport("user32.dll")] static extern bool OpenClipboard(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool CloseClipboard();
    [DllImport("user32.dll")] static extern IntPtr GetClipboardData(uint format);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint DragQueryFileW(IntPtr h, uint index, StringBuilder? name, uint capacity);
}
