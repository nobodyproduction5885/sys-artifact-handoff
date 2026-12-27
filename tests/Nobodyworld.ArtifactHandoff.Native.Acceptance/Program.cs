using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Windows.Automation;

namespace Nobodyworld.ArtifactHandoff.Native.Acceptance;

// Executes only an exact supplied Outbox exe on newly created inert artifacts.
// All native/UIA operations are limited to HWNDs belonging to its owned child.
internal static class Program
{
    const string WindowTitle = "Nobodyworld · Return Feed";
    const int SwMinimize = 6;
    const uint WmClose = 0x10;
    const uint LvmGetItemCount = 0x1004;
    const uint SmtoAbortIfHung = 0x0002;
    static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    delegate bool EnumWindowsCallback(IntPtr hwnd, IntPtr state);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsCallback callback, IntPtr state);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(
        IntPtr parent, EnumWindowsCallback callback, IntPtr state);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetClassName(IntPtr hwnd, StringBuilder className, int maxCount);
    [DllImport("user32.dll", CharSet = CharSet.Unicode,
        EntryPoint = "SendMessageTimeoutW", SetLastError = true)]
    static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint message, IntPtr wParam,
        IntPtr lParam, uint flags, uint timeout, out IntPtr result);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int length);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr hwnd, int command);
    [DllImport("user32.dll")] static extern bool PostMessage(
        IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    sealed class Refusal(string code) : Exception(code) { }
    sealed record Child(int Exit, string Stdout, string Stderr, int Pid);
    sealed class Evidence
    {
        public int SchemaVersion { get; init; } = 1;
        public string Status { get; set; } = "NOT_RUN";
        public string Mode { get; set; } = "";
        public string SourceHead { get; set; } = "";
        public string BinarySha256 { get; set; } = "";
        public int SessionId { get; init; } = Process.GetCurrentProcess().SessionId;
        public int? OwnedProcessId { get; set; }
        public string? OwnedWindowHandle { get; set; }
        public bool ForcedOwnedCleanup { get; set; }
        public string BrowserUpload { get; init; } = "NOT_ATTEMPTED";
        public bool ClipboardModified { get; init; }
        public bool UnrelatedWindowControlled { get; init; }
        public string? Failure { get; set; }
        public SortedDictionary<string, object> Observed { get; } = new();
    }

    static int Main(string[] args)
    {
        string run = "";
        Evidence evidence = new();
        Process? tray = null;
        IntPtr window = IntPtr.Zero;
        try
        {
            if (args.Length is not (10 or 16)) throw new Refusal("EXACT_ARGUMENT_COUNT_REQUIRED");
            var opts = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 0; i < args.Length; i += 2)
                if (!args[i].StartsWith("--", StringComparison.Ordinal) ||
                    string.IsNullOrWhiteSpace(args[i + 1]) ||
                    !opts.TryAdd(args[i], args[i + 1]))
                    throw new Refusal("INVALID_ARGUMENT_VECTOR");
            var allowed = new List<string> { "--exe", "--exe-sha256", "--mode", "--source-head", "--run" };
            if (opts.ContainsKey("--index")) allowed.AddRange(["--index", "--index-sha256", "--approved-selection"]);
            if (!opts.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(allowed))
                throw new Refusal("UNRECOGNIZED_ARGUMENT");
            string exe = opts["--exe"];
            string sha = opts["--exe-sha256"];
            string mode = opts["--mode"];
            run = opts["--run"];
            string sourceHead = opts["--source-head"];
            if (!OperatingSystem.IsWindows() || !Environment.UserInteractive ||
                evidence.SessionId == 0)
                throw new Refusal("INTERACTIVE_DESKTOP_REQUIRED");
            if (mode is not ("core" or "operator") ||
                sha.Length != 64 || !sha.All(Uri.IsHexDigit) ||
                sourceHead.Length != 40 || !sourceHead.All(Uri.IsHexDigit))
                throw new Refusal("INVALID_REVIEW_IDENTITY");
            if (!Path.IsPathFullyQualified(exe) || !File.Exists(exe) ||
                !Path.IsPathFullyQualified(run) || !Directory.Exists(run) ||
                Directory.EnumerateFileSystemEntries(run).Any() ||
                (File.GetAttributes(exe) & FileAttributes.ReparsePoint) != 0)
                throw new Refusal("EXPLICIT_EMPTY_OWNED_RUN_REQUIRED");
            if (!Sha(exe).Equals(sha, StringComparison.OrdinalIgnoreCase))
                throw new Refusal("EXECUTABLE_SHA256_MISMATCH");
            evidence.Mode = mode;
            evidence.SourceHead = sourceHead;
            evidence.BinarySha256 = Sha(exe);
            string queue = Path.Combine(run, "queue");
            Directory.CreateDirectory(queue);
            string fileA = Path.Combine(run, "inert-first.txt");
            string fileB = Path.Combine(run, "inert-second.txt");
            File.WriteAllText(fileA, "Inert first artifact\n", new UTF8Encoding(false));
            File.WriteAllText(fileB, "Inert second artifact\n", new UTF8Encoding(false));
            evidence.Observed["SourceSha256"] = new[] { Sha(fileA), Sha(fileB) };
            CheckReply(Call(exe, "add", "--root", queue, "--file", fileA,
                "--expected-sha256", Sha(fileA), "--context-key", "native.first",
                "--context-label", "Native first chat", "--run-id", "native-first"),
                "QUEUED_LOCALLY", "FIRST_ADD");
            string state = Path.Combine(queue, "outbox.json");
            evidence.Observed["QueueShaAfterFirst"] = Sha(state);
            tray = Launch(exe, queue);
            int ownedPid = tray.Id;
            evidence.OwnedProcessId = ownedPid;
            evidence.Observed["OwnedProcessStartUtc"] = tray.StartTime.ToUniversalTime();
            evidence.Observed["OwnedProcessSession"] = tray.SessionId;
            if (tray.HasExited || tray.SessionId != evidence.SessionId ||
                !Until(() => Windows(ownedPid).Count == 1, 9000))
                throw new Refusal("ONE_OWNED_NATIVE_WINDOW_NOT_FOUND");
            window = Windows(ownedPid).Single();
            evidence.OwnedWindowHandle = $"0x{window.ToInt64():x}";
            evidence.Observed["NativeWindowTitle"] = Title(window);
            if (!Until(() => ContainsRow(window, "inert-first.txt"), 7000))
                throw new Refusal("FIRST_LISTVIEW_ROW_NOT_VISIBLE");

            // ShowWindow is invoked ONLY after exact child PID/HWND validation.
            if (tray.HasExited || !OwnedBy(window, ownedPid))
                throw new Refusal("WINDOW_OWNER_CHANGED_OR_EXITED");
            ShowWindow(window, SwMinimize);
            if (!Until(() => IsIconic(window), 3000))
                throw new Refusal("OWNED_WINDOW_MINIMIZE_FAILED");
            evidence.Observed["WasMinimized"] = true;
            CheckReply(Call(exe, "add", "--root", queue, "--file", fileB,
                "--expected-sha256", Sha(fileB), "--context-key", "native.second",
                "--context-label", "Native second chat", "--run-id", "native-second"),
                "QUEUED_LOCALLY", "SECOND_ADD");
            int expectedRows = 2;
            var multipartNames = new List<string>();
            if (opts.TryGetValue("--index", out string? index))
            {
                var pub = Call(exe, "publish-set", "--root", queue, "--index", index,
                    "--index-sha256", opts["--index-sha256"], "--approved-selection", opts["--approved-selection"],
                    "--completed-utc", DateTime.UtcNow.AddSeconds(-2).ToString("O"));
                CheckReply(pub, "QUEUED_MULTIPART_VERIFIED", "INDEXED_SET");
                using var result = JsonDocument.Parse(pub.Stdout);
                var items = result.RootElement.GetProperty("Items").EnumerateArray().ToArray();
                foreach (var item in items)
                {
                    int n = item.GetProperty("Number").GetInt32();
                    string name = item.GetProperty("FileName").GetString()!;
                    multipartNames.Add(n == 0 ? "Index · " + name :
                        $"{item.GetProperty("Group").GetString()} · {n}/{items.Length-1} · {name}");
                }
                expectedRows += items.Length;
            }
            string afterSecond = Sha(state);
            evidence.Observed["QueueShaAfterSecond"] = afterSecond;
            var show = Call(exe, "show", "--root", queue);
            CheckReply(show, "OUTBOX_SHOW_REQUEST_SIGNALLED", "SECOND_SHOW");
            evidence.Observed["SecondShowPid"] = show.Pid;
            if (!Until(() => !IsIconic(window) && Windows(ownedPid).Count == 1 &&
                    Windows(ownedPid)[0] == window &&
                    ContainsRow(window, "inert-first.txt") &&
                    ContainsRow(window, "inert-second.txt"), 10000))
                throw new Refusal("SAME_WINDOW_RESTORE_REFRESH_NOT_OBSERVED");
            if (multipartNames.Count > 0)
            {
                if (!Until(() => multipartNames.All(name => Rows(window).Any(row => row.Contains(name, StringComparison.Ordinal))) &&
                    ContainsRow(window, "Index · "), 8000)) throw new Refusal("INDEXED_SET_ROWS_NOT_OBSERVED");
                evidence.Observed["MultipartRows"] = multipartNames;
            }
            evidence.Observed["VisibleRowsAfterRestore"] = Rows(window);
            evidence.Observed["RestoredOriginalHandle"] = true;
            if (Sha(state) != afterSecond)
                throw new Refusal("SECOND_SHOW_MUTATED_QUEUE");

            if (mode == "operator")
            {
                if (tray.HasExited) throw new Refusal("OWNED_UI_EXITED_BEFORE_INTERACTION");
                ChooseChat(window, ownedPid, "Native second chat");
                if (!Until(() => ContainsRow(window, "inert-second.txt") &&
                    !ContainsRow(window, "inert-first.txt"), 7000))
                    throw new Refusal("NATIVE_CHAT_FILTER_NOT_OBSERVED");
                evidence.Observed["VisibleRowsAfterFilter"] = Rows(window);
                ChooseRow(window, "inert-second.txt");
                ClickOwnedButton(window, "Check source");
                if (!Until(() => ContainsText(window, "SOURCE VERIFIED locally"), 6000))
                    throw new Refusal("SOURCE_VERIFIED_UI_NOT_OBSERVED");
                evidence.Observed["SourceVerifiedUi"] = true;
                File.AppendAllText(fileB, "changed private fixture\n");
                ClickOwnedButton(window, "Check source");
                if (!Until(() => ContainsText(window,
                    "SOURCE BLOCKED: DIGEST_MISMATCH"), 6000))
                    throw new Refusal("CHANGED_SOURCE_REFUSAL_NOT_VISIBLE");
                evidence.Observed["ChangedSourceRefusalUi"] = true;
            }

            if (Sha(state) != afterSecond)
                throw new Refusal("UI_OR_REFUSAL_CHANGED_QUEUE");
            var status = Call(exe, "status", "--root", queue);
            CheckReply(status, "LOCAL_QUEUE_ONLY", "FINAL_STATUS");
            using (var json = JsonDocument.Parse(status.Stdout))
            {
                var root = json.RootElement;
                if (root.GetProperty("Pending").GetInt32() != expectedRows ||
                    root.GetProperty("BrowserUpload").GetString() != "NOT_VERIFIED" ||
                    root.GetProperty("Items").EnumerateArray().Any(x =>
                        x.GetProperty("Status").GetString() != "READY"))
                    throw new Refusal("QUEUED_STATUS_WAS_MUTATED");
            }
            evidence.Observed["QueueShaAfterUi"] = Sha(state);
            evidence.Status = "PASS";
        }
        catch (Refusal e)
        {
            evidence.Status = "BLOCKED";
            evidence.Failure = e.Message;
            if (tray is not null && !tray.HasExited && window != IntPtr.Zero)
                CaptureOwnedUiDiagnostics(evidence, window, tray.Id);
        }
        catch (Exception e)
        {
            evidence.Status = "BLOCKED";
            evidence.Failure = "NATIVE_OBSERVATION_" + e.GetType().Name;
            if (tray is not null && !tray.HasExited && window != IntPtr.Zero)
                CaptureOwnedUiDiagnostics(evidence, window, tray.Id);
        }
        finally
        {
            if (tray is not null)
            {
                try
                {
                    if (tray.HasExited && evidence.Status == "PASS")
                    {
                        evidence.Status = "BLOCKED";
                        evidence.Failure = "OWNED_OUTBOX_EXITED_BEFORE_CLOSE";
                    }
                    if (!tray.HasExited)
                    {
                        if (window != IntPtr.Zero && OwnedBy(window, tray.Id))
                            PostMessage(window, WmClose, IntPtr.Zero, IntPtr.Zero);
                        if (!tray.WaitForExit(5000))
                        {
                            tray.Kill(entireProcessTree: true);
                            tray.WaitForExit(2000);
                            evidence.ForcedOwnedCleanup = true;
                            evidence.Status = "BLOCKED";
                            evidence.Failure ??= "OWNED_UI_GRACEFUL_CLOSE_FAILED";
                        }
                    }
                }
                catch (Exception)
                {
                    evidence.Status = "BLOCKED";
                    evidence.Failure ??= "OWNED_UI_CLEANUP_UNKNOWN";
                }
                tray.Dispose();
            }
            if (run.Length > 0 && Directory.Exists(run))
            {
                string receipt = Path.Combine(run, "native-outbox-receipt.json");
                File.WriteAllText(receipt, JsonSerializer.Serialize(evidence, JsonOptions),
                    new UTF8Encoding(false));
                Console.WriteLine("NATIVE_OUTBOX=" + evidence.Status);
                Console.WriteLine("MODE=" + evidence.Mode);
                Console.WriteLine("PRIVATE_RECEIPT=" + receipt);
                if (evidence.Failure is not null)
                    Console.WriteLine("REFUSAL=" + evidence.Failure);
            }
        }
        if (evidence.Failure != null) Console.Error.WriteLine(evidence.Failure);
        return evidence.Status == "PASS" ? 0 : 1;
    }

    static string Sha(string path) =>
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    static Process Launch(string exe, string root)
    {
        var p = Start(exe, false, "show", "--root", root);
        return Process.Start(p) ?? throw new Refusal("OWNED_UI_START_FAILED");
    }

    static ProcessStartInfo Start(string exe, bool headless, params string[] args)
    {
        var p = new ProcessStartInfo(exe) {
            UseShellExecute = false, CreateNoWindow = headless,
            RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(exe)!
        };
        foreach (string arg in args) p.ArgumentList.Add(arg);
        return p;
    }

    static Child Call(string exe, params string[] args)
    {
        using var p = Process.Start(Start(exe, true, args)) ??
            throw new Refusal("OWNED_CHILD_START_FAILED");
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        int pid = p.Id;
        if (!p.WaitForExit(8000))
        {
            p.Kill(entireProcessTree: true);
            p.WaitForExit(2000);
            throw new Refusal("OWNED_CHILD_TIMEOUT");
        }
        return new Child(p.ExitCode, stdout.GetAwaiter().GetResult().Trim(),
            stderr.GetAwaiter().GetResult().Trim(), pid);
    }

    static void CheckReply(Child c, string expected, string step)
    {
        if (c.Exit != 0 || c.Stderr.Length != 0)
            throw new Refusal(step + "_PROCESS_REFUSED");
        try
        {
            using var doc = JsonDocument.Parse(c.Stdout);
            if (doc.RootElement.GetProperty("SchemaVersion").GetInt32() != 1 ||
                doc.RootElement.GetProperty("Status").GetString() != expected)
                throw new Refusal(step + "_REPLY_MISMATCH");
        }
        catch (JsonException) { throw new Refusal(step + "_JSON_INVALID"); }
        catch (KeyNotFoundException) { throw new Refusal(step + "_FIELDS_MISSING"); }
    }

    static bool Until(Func<bool> check, int milliseconds)
    {
        var watch = Stopwatch.StartNew();
        while (watch.ElapsedMilliseconds < milliseconds)
        {
            try { if (check()) return true; }
            catch (ElementNotAvailableException) { }
            catch (InvalidOperationException) { }
            catch (Refusal) { } // transient UIA controls may not exist yet
            Thread.Sleep(100);
        }
        return false;
    }

    // Read-only diagnostics on the test-owned HWND, never the desktop root.
    // LVM_GETITEMCOUNT distinguishes an empty native list from a UIA gap.
    static void CaptureOwnedUiDiagnostics(Evidence evidence, IntPtr h, int pid)
    {
        if (!OwnedBy(h, pid))
        {
            evidence.Observed["OwnedUiDiagnostic"] = "WINDOW_OWNERSHIP_LOST";
            return;
        }
        try
        {
            var nativeLists = new List<object>();
            EnumChildWindows(h, (child, _) =>
            {
                if (!OwnedBy(child, pid)) return true;
                var b = new StringBuilder(160);
                GetClassName(child, b, b.Capacity);
                string className = b.ToString();
                if (className.Contains("SysListView32", StringComparison.OrdinalIgnoreCase))
                {
                    var ok = SendMessageTimeout(child, LvmGetItemCount,
                        IntPtr.Zero, IntPtr.Zero, SmtoAbortIfHung, 500,
                        out IntPtr count);
                    nativeLists.Add(new
                    {
                        Class = className,
                        Handle = $"0x{child.ToInt64():x}",
                        ItemCount = ok == IntPtr.Zero ? (int?)null :
                            checked((int)count.ToInt64())
                    });
                }
                return nativeLists.Count < 8;
            }, IntPtr.Zero);
            evidence.Observed["OwnedNativeListViews"] = nativeLists;
        }
        catch (Exception ex)
        {
            evidence.Observed["OwnedNativeListDiagnosticError"] = ex.GetType().Name;
        }

        try
        {
            var nodes = new List<object>();
            var pending = new Queue<(AutomationElement Element, int Depth)>();
            pending.Enqueue((Ui(h), 0));
            var walker = TreeWalker.RawViewWalker;
            int visited = 0;
            while (pending.Count > 0 && nodes.Count < 100 && visited++ < 180)
            {
                var (element, depth) = pending.Dequeue();
                var info = element.Current;
                if (info.ProcessId != pid) continue;
                string name = info.Name ?? "";
                if (name.Length > 160) name = name[..160];
                nodes.Add(new
                {
                    Depth = depth,
                    Type = info.ControlType.ProgrammaticName,
                    Class = info.ClassName,
                    Name = name,
                    Offscreen = info.IsOffscreen
                });
                if (depth >= 6) continue;
                var child = walker.GetFirstChild(element);
                for (int sibling = 0; child is not null && sibling < 48 &&
                    pending.Count < 120; sibling++)
                {
                    pending.Enqueue((child, depth + 1));
                    child = walker.GetNextSibling(child);
                }
            }
            evidence.Observed["OwnedUiTree"] = nodes;
        }
        catch (Exception ex)
        {
            evidence.Observed["OwnedUiTreeDiagnosticError"] = ex.GetType().Name;
        }
    }

    static bool OwnedBy(IntPtr h, int pid)
    {
        GetWindowThreadProcessId(h, out uint actual);
        return actual == (uint)pid;
    }

    static string Title(IntPtr h)
    {
        var b = new StringBuilder(300);
        GetWindowText(h, b, b.Capacity);
        return b.ToString();
    }

    static List<IntPtr> OwnedWindows(int pid)
    {
        var result = new List<IntPtr>();
        EnumWindows((h, _) => { if (OwnedBy(h, pid)) result.Add(h); return true; },
            IntPtr.Zero);
        return result;
    }

    static List<IntPtr> Windows(int pid) =>
        OwnedWindows(pid).Where(h => Title(h) == WindowTitle).ToList();

    static AutomationElement Ui(IntPtr h) => AutomationElement.FromHandle(h) ??
        throw new Refusal("OWNED_UI_AUTOMATION_UNAVAILABLE");

    // The WinForms ListView can have different container control types across
    // UIA providers. Find actual selectable artifact rows, always beneath the
    // verified test-owned form, without assuming a List/DataGrid ancestor.
    static AutomationElement[] ArtifactRows(IntPtr h) =>
        Ui(h).FindAll(TreeScope.Descendants, new OrCondition(
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem),
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.DataItem)))
        .Cast<AutomationElement>().Where(x =>
            x.Current.Name.Contains("inert-first.txt", StringComparison.Ordinal) ||
            x.Current.Name.Contains("inert-second.txt", StringComparison.Ordinal) ||
            x.Current.Name.Contains("multipart-index.json", StringComparison.Ordinal) ||
            x.Current.Name.Contains("part-", StringComparison.Ordinal))
        .ToArray();

    static string[] Rows(IntPtr h) =>
        ArtifactRows(h).Select(x => x.Current.Name).ToArray();

    static bool ContainsRow(IntPtr h, string filename) =>
        ArtifactRows(h).Any(x => !x.Current.IsOffscreen &&
            x.Current.Name.Contains(filename, StringComparison.Ordinal));

    static bool ContainsText(IntPtr h, string text) => Ui(h).FindAll(
        TreeScope.Descendants,
        new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
        .Cast<AutomationElement>()
        .Any(x => x.Current.Name.Contains(text, StringComparison.Ordinal));

    static void ChooseRow(IntPtr h, string filename)
    {
        var row = ArtifactRows(h).FirstOrDefault(x =>
            !x.Current.IsOffscreen &&
            x.Current.Name.Contains(filename, StringComparison.Ordinal))
            ?? throw new Refusal("OWNED_LIST_ROW_MISSING");
        if (!row.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object pattern))
            throw new Refusal("LIST_ROW_NOT_SELECTABLE");
        ((SelectionItemPattern)pattern).Select();
    }

    static void ClickOwnedButton(IntPtr h, string name)
    {
        var buttons = Ui(h).FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button));
        // WinForms may expose AccessibleName instead of the visible caption.
        // Both values are fixed by this repo's OutboxForm; no fuzzy window scan.
        var button = buttons.Cast<AutomationElement>().FirstOrDefault(x =>
            x.Current.Name == name ||
            (name == "Check source" && x.Current.Name == "Check SHA-256 for selected source artifact"))
            ?? throw new Refusal("OWNED_SOURCE_BUTTON_MISSING");
        if (!button.TryGetCurrentPattern(InvokePattern.Pattern, out object pattern))
            throw new Refusal("OWNED_SOURCE_BUTTON_NOT_INVOCABLE");
        ((InvokePattern)pattern).Invoke();
    }

    static void ChooseChat(IntPtr h, int pid, string label)
    {
        var combos = Ui(h).FindAll(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ComboBox));
        var combo = combos.Cast<AutomationElement>().FirstOrDefault(x =>
            x.Current.Name.Contains("Filter queued artifacts", StringComparison.Ordinal))
            ?? (combos.Count == 1 ? combos[0] : null)
            ?? throw new Refusal("OWNED_CHAT_SELECTOR_MISSING");
        if (combo.Current.ProcessId != pid ||
            !combo.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out object expand))
            throw new Refusal("OWNED_CHAT_SELECTOR_NOT_EXPANDABLE");
        ((ExpandCollapsePattern)expand).Expand();
        AutomationElement? option = null;
        if (!Until(() =>
        {
            // First search beneath the verified combo itself. If WinForms
            // presents its option list in a separate native popup, search
            // only that separately owned HWND. Never select an artifact row
            // from the main form by mistake.
            option = combo.FindAll(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty,
                    ControlType.ListItem)).Cast<AutomationElement>()
                .FirstOrDefault(x => x.Current.Name.Contains(label, StringComparison.Ordinal));
            if (option is not null) return true;
            foreach (IntPtr owned in OwnedWindows(pid).Where(x => x != h))
            {
                var popup = AutomationElement.FromHandle(owned);
                if (popup is null) continue;
                option = popup.FindAll(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty,
                        ControlType.ListItem)).Cast<AutomationElement>()
                    .FirstOrDefault(x => x.Current.Name.Contains(label, StringComparison.Ordinal));
                if (option is not null) return true;
            }
            return false;
        }, 5000) || option is null || option.Current.ProcessId != pid ||
            !option.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object selection))
            throw new Refusal("OWNED_CHAT_OPTION_NOT_SELECTABLE");
        ((SelectionItemPattern)selection).Select();
    }
}
