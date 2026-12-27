using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Nobodyworld.ArtifactHandoff;

namespace Nobodyworld.ArtifactHandoff.Outbox;

/// <summary>
/// Drag SOURCE, not an ingester or browser automation. Unconfirmed items remain
/// on disk so missed artifacts can be reopened and supplied retroactively.
/// </summary>
public sealed class OutboxForm : Form
{
    private readonly OutboxStore _store;
    private readonly OutboxLocalActions _localActions;
    private readonly ListView _files = new();
    private readonly ComboBox _contextSelector = new();
    private readonly Label _counts = new();
    private readonly Button _checkSource = new();
    private readonly Dictionary<string, string> _sourceChecks = new(StringComparer.Ordinal);
    private readonly Label _heading = new();
    private readonly Label _detail = new();
    private readonly Label _status = new();
    private readonly Button _openChat = new();
    private readonly Button _confirm = new();
    private readonly Button _refresh = new();
    private readonly Button _copyNote = new();
    private readonly Button _copyOutput = new();
    private readonly Button _copyAttachment = new();
    private readonly Button _markUnread = new();
    private readonly CheckBox _minimize = new();
    private readonly CheckBox _showConfirmed = new();
    private bool _dragging;
    private bool _refreshAfterDrag;
    private bool _updatingContextSelector;

    private sealed record ChatChoice(string? Key, string Caption)
    {
        public override string ToString() => Caption;
    }

    public OutboxForm(OutboxStore store)
    {
        _store = store;
        _localActions = new OutboxLocalActions(store, new WindowsOutboxClipboard());
        Text = "Nobodyworld · Return Feed";
        ClientSize = new Size(940, 620);
        MinimumSize = new Size(970, 660);
        BackColor = Color.FromArgb(243, 247, 253);
        Font = new Font("Segoe UI", 10);
        StartPosition = FormStartPosition.CenterScreen;
        FormClosing += (_, args) =>
        {
            if (_dragging) args.Cancel = true;
        };

        _heading.Text = "Return Feed · Unread / Read";
        _heading.Font = new Font("Segoe UI", 18, FontStyle.Bold);
        _heading.Left = 20;
        _heading.Top = 18;
        _heading.Width = 890;
        _heading.Height = 40;
        _heading.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        Controls.Add(_heading);

        var instruction = new Label
        {
            Left = 20, Top = 62, Width = 890, Height = 47,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            Text = "Copy Output, Copy Attachment (file clipboard), or DRAG AN ARTIFACT ROW into ChatGPT.\n" +
                   "Read means locally handled, never verified browser upload. Keep the intended chat selected."
        };
        Controls.Add(instruction);

        var filterLabel = new Label
        {
            Text = "Show chat:", Left = 20, Top = 120, Width = 90, Height = 24
        };
        Controls.Add(filterLabel);
        _contextSelector.Left = 110;
        _contextSelector.Top = 114;
        _contextSelector.Width = 355;
        _contextSelector.DropDownStyle = ComboBoxStyle.DropDownList;
        _contextSelector.AccessibleName = "Filter queued artifacts by intended chat";
        _contextSelector.SelectedIndexChanged += (_, _) =>
        {
            if (!_updatingContextSelector) Reload();
        };
        Controls.Add(_contextSelector);

        _counts.Left = 490;
        _counts.Top = 118;
        _counts.Width = 415;
        _counts.Height = 26;
        _counts.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        Controls.Add(_counts);

        _files.Left = 20;
        _files.Top = 155;
        _files.Width = 890;
        _files.Height = 251;
        _files.Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                        AnchorStyles.Left | AnchorStyles.Right;
        _files.View = View.Details;
        _files.FullRowSelect = true;
        _files.HideSelection = false;
        _files.MultiSelect = false;
        _files.ShowGroups = true;
        _files.ShowItemToolTips = true;
        _files.Columns.Add("Artifact · drag row", 220);
        _files.Columns.Add("Intended chat", 190);
        _files.Columns.Add("Producer / run", 170);
        _files.Columns.Add("Completed", 130);
        _files.Columns.Add("Handoff state", 180);
        _files.SelectedIndexChanged += (_, _) => RefreshDetail();
        _files.ItemDrag += DragSelectedArtifact;
        Controls.Add(_files);

        _detail.Left = 20;
        _detail.Top = 414;
        _detail.Width = 890;
        _detail.Height = 49;
        _detail.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
        _detail.Text = "Choose an artifact. Its chat label is an intent, not an authenticated browser binding.";
        _detail.AutoEllipsis = true;
        Controls.Add(_detail);

        _copyOutput.Text = "Copy Output";
        _copyOutput.Left = 20;
        _copyOutput.Top = 477;
        _copyOutput.Width = 135;
        _copyOutput.Height = 34;
        _copyOutput.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _copyOutput.Click += (_, _) => CopyReviewedOutput();
        Controls.Add(_copyOutput);

        _copyAttachment.Text = "Copy Attachment";
        _copyAttachment.Left = 165;
        _copyAttachment.Top = 477;
        _copyAttachment.Width = 155;
        _copyAttachment.Height = 34;
        _copyAttachment.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _copyAttachment.Click += (_, _) => CopyFileToClipboard();
        Controls.Add(_copyAttachment);

        _openChat.Text = "Open intended chat";
        _openChat.Left = 330;
        _openChat.Top = 477;
        _openChat.Width = 140;
        _openChat.Height = 34;
        _openChat.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _openChat.Click += (_, _) => OpenChat();
        Controls.Add(_openChat);

        _confirm.Text = "I see it attached";
        _confirm.Left = 480;
        _confirm.Top = 477;
        _confirm.Width = 150;
        _confirm.Height = 34;
        _confirm.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _confirm.Click += (_, _) => ConfirmAttachment();
        Controls.Add(_confirm);

        _refresh.Text = "Refresh queue";
        _refresh.Left = 640;
        _refresh.Top = 477;
        _refresh.Width = 115;
        _refresh.Height = 34;
        _refresh.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _refresh.Click += (_, _) => Reload();
        Controls.Add(_refresh);

        _copyNote.Text = "Copy chat note";
        _copyNote.Left = 20;
        _copyNote.Top = 524;
        _copyNote.Width = 145;
        _copyNote.Height = 34;
        _copyNote.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _copyNote.Click += (_, _) => CopyChatNote();
        Controls.Add(_copyNote);

        _checkSource.Text = "Check source";
        _checkSource.Left = 760;
        _checkSource.Top = 477;
        _checkSource.Width = 145;
        _checkSource.Height = 34;
        _checkSource.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _checkSource.Click += (_, _) => VerifySelectedSource();
        _checkSource.AccessibleName = "Check SHA-256 for selected source artifact";
        Controls.Add(_checkSource);

        _markUnread.Text = "Mark Unread";
        _markUnread.Left = 175;
        _markUnread.Top = 524;
        _markUnread.Width = 125;
        _markUnread.Height = 28;
        _markUnread.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        _markUnread.Click += (_, _) => MarkSelectedUnread();
        Controls.Add(_markUnread);

        _minimize.Text = "Minimize after OS copy";
        _minimize.Left = 315;
        _minimize.Top = 524;
        _minimize.Width = 220;
        _minimize.Height = 25;
        _minimize.Checked = true;
        _minimize.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        Controls.Add(_minimize);

        _showConfirmed.Text = "Show confirmed";
        _showConfirmed.Checked = true;
        _showConfirmed.Left = 730;
        _showConfirmed.Top = 524;
        _showConfirmed.Width = 180;
        _showConfirmed.Height = 25;
        _showConfirmed.Anchor = AnchorStyles.Right | AnchorStyles.Bottom;
        _showConfirmed.CheckedChanged += (_, _) => Reload();
        Controls.Add(_showConfirmed);

        _status.Left = 20;
        _status.Top = 566;
        _status.Width = 890;
        _status.Height = 34;
        _status.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
        _status.Text = "No file is uploaded or sent by this window.";
        Controls.Add(_status);

        Reload();
    }

    // The lease notification is marshalled to this form's UI thread.
    internal void HandleShowRequest()
    {
        if (IsDisposed || Disposing) return;
        if (_dragging)
        {
            _refreshAfterDrag = true;
            return;
        }
        try
        {
            Reload();
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            BringToFront();
            Activate();
            _status.Text = "Queue refreshed from another local show request. " +
                "Check the intended chat before dragging; no upload verified.";
        }
        catch (OutboxRefusal refusal)
        {
            _status.Text = "Queue refresh refused: " + refusal.Code +
                ". No upload verified.";
        }
    }

    private OutboxItem? Selected()
    {
        if (_files.SelectedItems.Count != 1 ||
            _files.SelectedItems[0].Tag is not string id)
            return null;
        return _store.Load().Items.FirstOrDefault(x => x.Id == id);
    }

    private void Reload()
    {
        string? selectedId = _files.SelectedItems.Count == 1
            ? _files.SelectedItems[0].Tag as string : null;
        string? intendedContext = (_contextSelector.SelectedItem as ChatChoice)?.Key;
        var data = _store.Load();
        var allCounts = OutboxSummary.Count(data.Items);
        int unreadCount = data.Items.Count(item => !OutboxView.IsRead(item));
        _counts.Text = $"{unreadCount} unread · {data.Items.Count - unreadCount} read · " +
            $"{allCounts.Pending} not confirmed";

        _updatingContextSelector = true;
        _contextSelector.BeginUpdate();
        try
        {
            _contextSelector.Items.Clear();
            _contextSelector.Items.Add(new ChatChoice(null,
                $"All chats ({allCounts.Pending} pending)"));
            foreach (var group in data.Items.GroupBy(x => x.ContextKey)
                .OrderBy(g => g.First().ContextLabel, StringComparer.OrdinalIgnoreCase))
            {
                int pending = group.Count(x => x.Status != OutboxStore.UserConfirmed);
                _contextSelector.Items.Add(new ChatChoice(group.Key,
                    $"{group.First().ContextLabel} ({pending} pending)"));
            }
            int chosen = 0;
            for (int i = 1; i < _contextSelector.Items.Count; i++)
            {
                if ((_contextSelector.Items[i] as ChatChoice)?.Key == intendedContext)
                {
                    chosen = i;
                    break;
                }
            }
            _contextSelector.SelectedIndex = chosen;
        }
        finally
        {
            _contextSelector.EndUpdate();
            _updatingContextSelector = false;
        }

        string? context = (_contextSelector.SelectedItem as ChatChoice)?.Key;
        var visible = OutboxView.Visible(data, context, _showConfirmed.Checked);
        _files.BeginUpdate();
        try
        {
            _files.Items.Clear();
            _files.Groups.Clear();
            string? previous = null;
            ListViewGroup? block = null;
            foreach (var item in visible)
            {
                var tag = item.Multipart;
                bool read = OutboxView.IsRead(item);
                string key = read ? "read" : tag?.IndexSha256 ?? "unread";
                if (key != previous)
                {
                    string heading = read ? "Read · first handled first" : tag == null ? "Unread · newest completion first" :
                        $"Unread · {item.OriginRepo} · {item.RunId} · index + {tag.PartCount} parts";
                    block = new ListViewGroup(heading);
                    _files.Groups.Add(block);
                    previous = key;
                }
                string name = tag == null ? item.FileName : tag.Number == 0 ? $"Index · {item.FileName}" :
                    $"{tag.Group} · {tag.Number}/{tag.PartCount} · {item.FileName}";
                var row = new ListViewItem(name, block) { Tag = item.Id };
                row.SubItems.Add(item.ContextLabel);
                row.SubItems.Add((item.OriginRepo ?? "local") +
                    (item.RunId is null ? "" : " · " + item.RunId));
                row.SubItems.Add((item.CompletedUtc ?? item.EnqueuedUtc)
                    .ToLocalTime().ToString("g") +
                    (item.CompletedUtc is null ? " *" : ""));
                row.SubItems.Add(item.Status switch
                {
                    OutboxStore.Ready => "READY",
                    OutboxStore.OsDropUnverified => "OS drop unverified",
                    OutboxStore.UserConfirmed => "User confirmed",
                    _ => "UNKNOWN"
                });
                string source = _sourceChecks.TryGetValue(item.Id, out string? check)
                    ? check : "Not checked";
                row.ToolTipText = "Source: " + source +
                    ". * = completion unknown, ordered by enqueue time. " +
                    "Read only reflects local copying or dragging.";
                if (source.StartsWith("BLOCKED:", StringComparison.Ordinal))
                    row.ForeColor = Color.DarkRed;
                _files.Items.Add(row);
                if (item.Id == selectedId) row.Selected = true;
            }
            _status.Text = $"{visible.Length} visible · {allCounts.Pending} pending in all chats. " +
                "A queue state is not an authenticated browser attachment.";
        }
        finally
        {
            _files.EndUpdate();
        }
        RefreshDetail();
    }

    private void RefreshDetail()
    {
        var entry = Selected();
        _openChat.Enabled = entry?.ChatUrl is not null;
        _copyNote.Enabled = entry is not null;
        _copyOutput.Enabled = entry is not null &&
            entry.Status != OutboxStore.UserConfirmed &&
            entry.FileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        _copyAttachment.Enabled = entry is not null &&
            entry.Status != OutboxStore.UserConfirmed;
        _markUnread.Enabled = entry?.FirstHandledUtc is not null;
        _checkSource.Enabled = entry is not null &&
            entry.Status != OutboxStore.UserConfirmed;
        _confirm.Enabled = entry is not null &&
            entry.Status != OutboxStore.UserConfirmed;
        _detail.Text = entry is null
            ? "Select a file to see its intended destination, origin and SHA-256."
            : $"Chat intent: {entry.ContextLabel} · {entry.ChatUrl ?? "URL not supplied"}\n" +
              $"Source: {entry.OriginRepo ?? "local"} / {entry.RunId ?? "no run ID"} · " +
              $"SHA-256 {entry.Sha256[..12]}… · source: " +
              (_sourceChecks.TryGetValue(entry.Id, out string? source)
                ? source : "not checked; rechecked on copy or drag");
    }

    // Inspects one selected file only, not all potentially large queue sources.
    // This check is ephemeral: every drag independently re-inspects the source.
    private void VerifySelectedSource()
    {
        var entry = Selected();
        if (entry is null) return;
        try
        {
            _store.VerifyForDrag(entry.Id);
            _sourceChecks[entry.Id] = "Verified";
            Reload();
            _status.Text = "SOURCE VERIFIED locally. It is checked again before drag.";
        }
        catch (Exception e)
        {
            string code = e switch
            {
                OutboxRefusal refusal => refusal.Code,
                HandoffException refusal => refusal.Code,
                _ => "LOCAL_SOURCE_CHECK_FAILURE"
            };
            _sourceChecks[entry.Id] = "BLOCKED:" + code;
            Reload();
            _status.Text = "SOURCE BLOCKED: " + code +
                ". No file was offered or uploaded.";
        }
    }

    private void DragSelectedArtifact(object? sender, ItemDragEventArgs args)
    {
        if (_dragging || args.Item is not ListViewItem row ||
            row.Tag is not string id) return;
        _dragging = true;
        try
        {
            // Hash the actual, current bytes immediately before offering CF_HDROP.
            var entry = _store.VerifyForDrag(id);
            _sourceChecks[id] = "Verified";
            _detail.Text = "Drag to the displayed intended ChatGPT chat. " +
                "A Windows Copy result is not proof that the upload completed.";
            var fileDrop = _localActions.PrepareDrag(id);
            var effect = _files.DoDragDrop(fileDrop, DragDropEffects.Copy);
            if ((effect & DragDropEffects.Copy) != 0)
            {
                _store.RecordOsCopyReturned(id);
                Reload();
                _status.Text = "OS DROP COPY RETURNED — browser attachment NOT VERIFIED. " +
                    "Use 'I see it attached' only after checking the correct ChatGPT composer.";
                if (_minimize.Checked) WindowState = FormWindowState.Minimized;
            }
            else
            {
                _status.Text = "No OS Copy was reported. File remains pending and can be dragged again.";
            }
        }
        catch (Exception e)
        {
            string code = e switch
            {
                OutboxRefusal refusal => refusal.Code,
                HandoffException refusal => refusal.Code,
                _ => "LOCAL_DRAG_FAILURE"
            };
            _sourceChecks[id] = "BLOCKED:" + code;
            Reload();
            _status.Text = "DRAG BLOCKED — " + code + ". No upload claimed.";
        }
        finally
        {
            _dragging = false;
            if (_refreshAfterDrag)
            {
                _refreshAfterDrag = false;
                HandleShowRequest();
            }
        }
    }

    private void OpenChat()
    {
        var entry = Selected();
        if (entry?.ChatUrl is null || !OutboxStore.IsAcceptedChatUrl(entry.ChatUrl)) return;
        try
        {
            // Explicit click only; uses the configured HTTPS handler, not guessed
            // browser profile/tab or an authenticated conversation binding.
            Process.Start(new ProcessStartInfo(entry.ChatUrl) { UseShellExecute = true });
        }
        catch (Exception)
        {
            _status.Text = "Could not open the provided ChatGPT conversation URL.";
        }
    }

    private void CopyChatNote()
    {
        var entry = Selected();
        if (entry is null) return;
        // Clipboard is modified ONLY by an explicit user click. No source paths,
        // raw logs, scripts or unreviewed bytes are placed on the clipboard.
        string note = "Please inspect the attached artifact and, when it is an " +
            "evidence ZIP, read manifest.json and the included PowerShell " +
            "command/output before assessing the run." + Environment.NewLine +
            "Intended chat: " + entry.ContextLabel + Environment.NewLine +
            "Artifact: " + entry.FileName + Environment.NewLine +
            "SHA-256: " + entry.Sha256 + Environment.NewLine +
            "Origin: " + (entry.OriginRepo ?? "unspecified") + Environment.NewLine +
            "Run: " + (entry.RunId ?? "unspecified") + Environment.NewLine +
            "Browser upload independently authenticated: NO";
        try
        {
            new WindowsOutboxClipboard().WriteText(note);
            _status.Text = "Reviewed chat note copied on explicit click. " +
                "Paste it only into the intended chat; file still requires drag.";
        }
        catch (Exception)
        {
            _status.Text = "Clipboard unavailable; no upload or attachment claimed.";
        }
    }


    // Both copy actions require an explicit click. They never navigate Edge.
    private void CopyReviewedOutput()
    {
        var entry = Selected();
        if (entry is null) return;
        try
        {
            _localActions.CopyOutput(entry.Id);
            Reload();
            _status.Text = "Reviewed output copied. Paste only into the intended chat. " +
                "No remote delivery verified.";
        }
        catch (Exception e)
        {
            _status.Text = "COPY OUTPUT REFUSED: " +
                (e is OutboxRefusal r ? r.Code : "LOCAL_COPY_OUTPUT_FAILURE") +
                ". Clipboard effects are not a browser receipt.";
        }
    }

    private void CopyFileToClipboard()
    {
        var entry = Selected();
        if (entry is null) return;
        try
        {
            _localActions.CopyAttachment(entry.Id);
            Reload();
            _status.Text = "Verified file copied as Windows file clipboard data. " +
                "Paste in the intended chat; if Edge refuses file paste, drag the row. " +
                "Upload not verified.";
        }
        catch (Exception e)
        {
            _status.Text = "COPY ATTACHMENT REFUSED: " +
                (e is OutboxRefusal r ? r.Code : "LOCAL_FILE_CLIPBOARD_FAILURE") +
                ". If Windows accepted a copy but state could not be saved, " +
                "verify the clipboard before retrying.";
        }
    }

    private void MarkSelectedUnread()
    {
        var entry = Selected();
        if (entry is null) return;
        try
        {
            _store.MarkUnread(entry.Id);
            Reload();
            _status.Text = "Moved back to Unread; attachment confirmation unchanged.";
        }
        catch (Exception e)
        {
            _status.Text = "MARK UNREAD REFUSED: " +
                (e is OutboxRefusal r ? r.Code : "LOCAL_STATE_FAILURE");
        }
    }

    private void ConfirmAttachment()
    {
        var entry = Selected();
        if (entry is null) return;
        var decision = MessageBox.Show(this,
            "Did you visually confirm '" + entry.FileName +
            "' is attached to the intended ChatGPT conversation?\n\n" +
            entry.ContextLabel + "\n\n" +
            "This records only your confirmation, not an authenticated server receipt.",
            "Confirm attached artifact", MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (decision != DialogResult.Yes) return;
        try
        {
            _store.RecordUserConfirmation(entry.Id);
            Reload();
            // Close only this form, and only after the user has confirmed that
            // every queued artifact was attached. Never close arbitrary Explorer
            // windows or infer upload success from DoDragDrop(Copy).
            if (_store.Load().Items.All(item =>
                item.Status == OutboxStore.UserConfirmed))
                Close();
        }
        catch (Exception e)
        {
            _status.Text = "Could not save confirmation: " +
                (e is OutboxRefusal r ? r.Code : "LOCAL_STATE_FAILURE");
        }
    }
}
