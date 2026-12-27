using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Nobodyworld.ArtifactHandoff.Outbox;

/// <summary>
/// A session-local, per-canonical-queue-root single-window lease. This is only
/// a native UI coordination signal. It does not authenticate a browser tab,
/// manipulate the clipboard, inspect source files or send evidence anywhere.
/// </summary>
public sealed class OutboxWindowLease : IDisposable
{
    private readonly Mutex _owner;
    private readonly EventWaitHandle _showRequest;
    private bool _disposed;

    private OutboxWindowLease(Mutex owner, EventWaitHandle showRequest, bool isPrimary)
    {
        _owner = owner;
        _showRequest = showRequest;
        IsPrimary = isPrimary;
    }

    public bool IsPrimary { get; }
    public WaitHandle Notifications => _showRequest;

    public static OutboxWindowLease Enter(OutboxStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        if (!OperatingSystem.IsWindows())
            throw new OutboxRefusal("WINDOWS_REQUIRED");

        // OutboxStore already validates the existing fixed-drive, canonical,
        // non-reparse root. A stable case-insensitive key avoids exposing
        // private local paths in named kernel object names.
        string key = Convert.ToHexString(SHA256.HashData(
            Encoding.UTF8.GetBytes(store.Root.TrimEnd('\\').ToUpperInvariant())));
        var notification = new EventWaitHandle(false, EventResetMode.AutoReset,
            @"Local\Nobodyworld.ArtifactOutbox.Show." + key);
        try
        {
            var owner = new Mutex(true,
                @"Local\Nobodyworld.ArtifactOutbox.Owner." + key, out bool createdNew);
            return new OutboxWindowLease(owner, notification, createdNew);
        }
        catch
        {
            notification.Dispose();
            throw;
        }
    }

    public void NotifyPrimary()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsPrimary) throw new InvalidOperationException("PRIMARY_CANNOT_NOTIFY_SELF");
        _showRequest.Set();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (IsPrimary) _owner.ReleaseMutex();
        }
        finally
        {
            _owner.Dispose();
            _showRequest.Dispose();
        }
    }
}
