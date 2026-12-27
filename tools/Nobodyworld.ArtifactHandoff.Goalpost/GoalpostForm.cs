using System.Drawing;
using System.Windows.Forms;

namespace Nobodyworld.ArtifactHandoff.Goalpost;

/// <summary>
/// A genuine local Windows OLE FileDrop target. No browser, network listener,
/// clipboard setter or simulated success path is involved in this form.
/// </summary>
public sealed class GoalpostForm : Form
{
    private readonly string _evidenceRoot;
    private readonly string? _expectedSha256;
    private readonly Label _target;
    private readonly Label _status;
    private readonly TextBox _receipt;
    private bool _busy;

    public GoalpostDelivery? LastDelivery { get; private set; }

    public GoalpostForm(string evidenceRoot, string? expectedSha256)
    {
        _evidenceRoot = evidenceRoot;
        _expectedSha256 = expectedSha256;

        Text = "Nobodyworld Goalpost — local drop receiver";
        ClientSize = new Size(770, 395);
        MinimumSize = new Size(580, 310);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 11);
        BackColor = Color.FromArgb(245, 248, 253);
        AllowDrop = true;

        var heading = new Label
        {
            Left = 25, Top = 17, Width = 720, Height = 34,
            Text = "Goalpost: prove receipt of one local file",
            Font = new Font("Segoe UI", 15, FontStyle.Bold),
            AutoEllipsis = true
        };
        Controls.Add(heading);

        _target = new Label
        {
            Left = 25, Top = 66, Width = 720, Height = 170,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = Color.FromArgb(226, 236, 251),
            ForeColor = Color.FromArgb(24, 52, 91),
            Text = "DRAG ONE INERT TEST FILE HERE\n\n" +
                   "The receiver copies and re-hashes the bytes privately.\n" +
                   "No file upload, external ingester or ChatGPT submission occurs.",
            TextAlign = ContentAlignment.MiddleCenter,
            AllowDrop = true
        };
        Controls.Add(_target);

        _status = new Label
        {
            Left = 25, Top = 247, Width = 720, Height = 47,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            Text = "READY — awaiting one real Windows FileDrop event",
            AutoEllipsis = true
        };
        Controls.Add(_status);

        _receipt = new TextBox
        {
            Left = 25, Top = 308, Width = 720, Height = 28,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            ReadOnly = true,
            PlaceholderText = "The private receipt path will appear here after the drop."
        };
        Controls.Add(_receipt);

        DragEnter += OnEnter;
        DragDrop += OnDrop;
        _target.DragEnter += OnEnter;
        _target.DragDrop += OnDrop;
        FormClosing += (_, args) =>
        {
            if (_busy) args.Cancel = true; // Never abandon a partially written receipt.
        };
    }

    private void OnEnter(object? sender, DragEventArgs args)
    {
        args.Effect = !_busy && LastDelivery is null && GetSingleFile(args.Data) is not null
            ? DragDropEffects.Copy
            : DragDropEffects.None;
    }

    private async void OnDrop(object? sender, DragEventArgs args)
    {
        string? file = GetSingleFile(args.Data);
        if (_busy || LastDelivery is not null || file is null)
        {
            args.Effect = DragDropEffects.None;
            return;
        }

        args.Effect = DragDropEffects.Copy;
        _busy = true;
        _status.Text = "VERIFYING — copying and re-reading received bytes...";
        _target.Text = "Processing one drop.\nDo not close this window until receipt verification finishes.";

        try
        {
            var accepted = await Task.Run(() =>
                GoalpostReceiver.ReceiveOsDrop(_evidenceRoot, file, _expectedSha256));
            LastDelivery = accepted;
            _receipt.Text = accepted.ReceiptPath;
            _status.Text = $"RECEIVED_VERIFIED — {accepted.Receipt.Bytes:N0} bytes / SHA-256 " +
                accepted.Receipt.Sha256[..16] + "…";
            _target.Text = "GOAL REACHED\n\nWindows FileDrop observed; persisted copy re-hashed.\n" +
                "External upload is NOT VERIFIED. Close to print the JSON result.";
        }
        catch (Exception ex)
        {
            string code = ex is GoalpostRefusal refusal ? refusal.Code :
                ex is Nobodyworld.ArtifactHandoff.HandoffException handoff ? handoff.Code :
                "LOCAL_RECEIVER_FAILURE";
            _status.Text = $"BLOCKED — {code}";
            _target.Text = "DROP REFUSED\n\nNo successful ingestion receipt was issued.\n" +
                "Review the private evidence root. You may try a different inert file.";
        }
        finally
        {
            _busy = false;
        }
    }

    private static string? GetSingleFile(IDataObject? data)
    {
        try
        {
            if (data?.GetDataPresent(DataFormats.FileDrop) != true ||
                data.GetData(DataFormats.FileDrop) is not string[] files ||
                files.Length != 1)
                return null;
            string file = files[0];
            // Drag-over must remain side-effect free and nonblocking. A mapped
            // network drive can also look like X:\, so File.Exists here would
            // probe an untrusted remote file on the UI thread. Only syntax is
            // checked at this stage; ReceiveOsDrop enforces fixed local drive,
            // canonical/reparse path admission and independent byte identity.
            if (file.Length < 3 ||
                !((file[0] >= 'A' && file[0] <= 'Z') ||
                  (file[0] >= 'a' && file[0] <= 'z')) ||
                file[1] != ':' || file[2] != '\\')
                return null;
            return file;
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.ExternalException
            or InvalidOperationException or ArgumentException)
        {
            // Untrusted/malformed OLE drag data must not crash the local receiver UI.
            return null;
        }
    }
}
