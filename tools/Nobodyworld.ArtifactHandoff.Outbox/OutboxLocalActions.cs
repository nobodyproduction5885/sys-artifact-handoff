using System.Collections.Specialized;
using System.Windows.Forms;

namespace Nobodyworld.ArtifactHandoff.Outbox;

// Production clipboard effects are explicit, never triggered by queue refresh,
// browser tab observation, or inspection. Tests use an inert recording adapter.
public interface IOutboxClipboard
{
    void WriteText(string text);
    void WriteFile(string exactPath);
}

public sealed class WindowsOutboxClipboard : IOutboxClipboard
{
    public void WriteText(string text) => Clipboard.SetText(text);

    public void WriteFile(string exactPath)
    {
        var files = new StringCollection();
        files.Add(exactPath);
        Clipboard.SetFileDropList(files);
    }
}

// Shared implementation for the user buttons and unattended inert contract
// tests. Remote upload, Edge navigation and chat message send are not effects.
public sealed class OutboxLocalActions(
    OutboxStore store, IOutboxClipboard clipboard)
{
    public OutboxItem CopyOutput(string id)
    {
        var source = store.VerifyForDrag(id);
        var output = OutboxPacketOutput.Read(source);
        clipboard.WriteText(output);
        return store.RecordLocalCopy(id, OutboxStore.CopyOutput);
    }

    public OutboxItem CopyAttachment(string id)
    {
        var source = store.VerifyForDrag(id);
        clipboard.WriteFile(source.FilePath);
        return store.RecordLocalCopy(id, OutboxStore.CopyAttachment);
    }

    // DataFormats.FileDrop is a local Windows drag source; consumers decide
    // whether to accept Copy. Do not record OS drop before that acceptance.
    public DataObject PrepareDrag(string id)
    {
        var source = store.VerifyForDrag(id);
        return new DataObject(DataFormats.FileDrop, new[] { source.FilePath });
    }
}
