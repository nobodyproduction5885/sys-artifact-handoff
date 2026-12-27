using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Nobodyworld.ArtifactHandoff;

[SupportedOSPlatform("windows")]
internal static class MultipartIO
{
    internal const int JsonLimit = 48 * 1024 * 1024;
    internal static readonly JsonSerializerOptions Json = new()
    {
        AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true, MaxDepth = 16
    };

    internal static void Require([DoesNotReturnIf(false)] bool ok, string code)
    {
        if (!ok) throw new HandoffException(code, 3);
    }

    internal static string Digest(Stream stream)
    {
        stream.Position = 0;
        string result = Convert.ToHexStringLower(SHA256.HashData(stream));
        stream.Position = 0;
        return result;
    }

    internal static T ReadJson<T>(string path, string digest, out long length, int maxBytes = JsonLimit)
    {
        using var input = Open(path);
        return ReadJson<T>(input, digest, out length, maxBytes);
    }

    internal static T ReadJson<T>(Stream input, string digest, out long length, int maxBytes = JsonLimit)
    {
        length = input.Length;
        Require(length > 0 && length <= maxBytes, "MULTIPART_JSON_SIZE");
        Require(Digest(input) == digest, "MULTIPART_JSON_DIGEST");
        return JsonSerializer.Deserialize<T>(input, Json) ?? throw new HandoffException("MULTIPART_JSON_INVALID", 3);
    }

    internal static void RequirePrivateSet(string path)
    {
        using var user = WindowsIdentity.GetCurrent();
        var security = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();
        Require(security.AreAccessRulesProtected && rules.All(r => r.AccessControlType != AccessControlType.Allow ||
            r.IdentityReference.Equals(user.User) || r.IdentityReference.Value == "S-1-5-18"), "MULTIPART_SET_NOT_PRIVATE");
    }

    internal static FileStream Open(string path)
    {
        HandoffRunner.ValidateLocation(path);
        using var parent = new Folder(Path.GetDirectoryName(path)!);
        var handle = OpenHandle(path, false);
        try { return new FileStream(handle, FileAccess.Read, 131072); }
        catch { handle.Dispose(); throw; }
    }

    internal static FileStream Create(string path) =>
        new(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 131072, FileOptions.WriteThrough);

    internal static void Space(string path, long estimate)
    {
        Require(new DriveInfo(Path.GetPathRoot(path)!).AvailableFreeSpace >= estimate, "MULTIPART_SPACE_INSUFFICIENT");
    }

    // Hold each ordinary directory against rename/delete before descending.
    internal sealed class Folder : IDisposable
    {
        private readonly List<SafeFileHandle> handles = [];
        public Folder(string path)
        {
            if (Path.GetPathRoot(path) != path) HandoffRunner.ValidateLocation(path);
            string root = Path.GetPathRoot(path) ?? throw new HandoffException("MULTIPART_ROOT_INVALID", 3);
            Require(root.Length == 3 && new DriveInfo(root).DriveType == DriveType.Fixed, "MULTIPART_ROOT_INVALID");
            string cursor = root;
            try
            {
                handles.Add(OpenHandle(cursor, true));
                foreach (var part in path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
                {
                    cursor = Path.Combine(cursor, part);
                    handles.Add(OpenHandle(cursor, true));
                }
            }
            catch { Dispose(); throw; }
        }
        public void Dispose()
        {
            for (int i = handles.Count - 1; i >= 0; i--) handles[i].Dispose();
            handles.Clear();
        }
    }

    internal static void NewPrivateDirectory(string path)
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        var sd = new RawSecurityDescriptor($"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)");
        byte[] bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        GCHandle pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var security = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = pinned.AddrOfPinnedObject() };
            // The caller validated the DOS path before adding the long-path API prefix.
            if (!CreateDirectoryW(@"\\?\" + path, ref security))
                throw new HandoffException("MULTIPART_DIRECTORY_CREATE_REFUSED_" + Marshal.GetLastWin32Error(), 3);
        }
        finally { pinned.Free(); }
    }

    private static SafeFileHandle OpenHandle(string path, bool directory)
    {
        // OPEN_REPARSE_POINT and handle-based identity checks reject aliases before reading bytes.
        var handle = CreateFileW(@"\\?\" + path, directory ? 0x80u : 0x80000000u, directory ? 3u : 1u,
            IntPtr.Zero, 3, 0x00200000u | (directory ? 0x02000000u : 0u), IntPtr.Zero);
        try
        {
            Require(!handle.IsInvalid && GetFileType(handle) == 1, "MULTIPART_OPEN_REFUSED");
            Require(GetFileInformationByHandle(handle, out var info), "MULTIPART_IDENTITY_UNAVAILABLE");
            Require((info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0 &&
                info.Attributes.HasFlag(FileAttributes.Directory) == directory && (directory || info.Links == 1),
                "MULTIPART_SPECIAL_OR_LINK");
            var normalized = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandleW(handle, normalized, (uint)normalized.Capacity, 0);
            Require(length > 0 && length < normalized.Capacity &&
                string.Equals(normalized.ToString().TrimEnd('\\'), (@"\\?\" + path).TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase), "MULTIPART_PATH_ALIAS");
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoNative
    {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll")]
    private static extern uint GetFileType(SafeFileHandle handle);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfoNative info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateDirectoryW(string path, ref SecurityAttributes security);
}
