using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using PersonalAV.Core;
using PersonalAV.Core.Ipc;

namespace PersonalAV.Tray;

public partial class ResultsWindow : Window
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private string? _shownKey;

    public ResultsWindow()
    {
        InitializeComponent();
        _timer.Tick += async (_, _) => await Refresh();
        Loaded += async (_, _) =>
        {
            _timer.Start();
            await Refresh(forceDetections: true);
        };
        Closed += (_, _) => _timer.Stop();
    }

    private async Task Refresh(bool forceDetections = false)
    {
        var response = await ServiceApi.TrySend(new PipeRequest(Commands.GetStatus), quiet: true);
        if (response is not { Ok: true })
        {
            StateText.Text = "Service unavailable";
            CountsText.Text = response?.Error ?? "Start the PersonalAV service, and run this app as Administrator.";
            CancelButton.IsEnabled = false;
            return;
        }

        var s = response.DataAs<ScanStatus>()!;
        bool running = s.State == ScanState.Running;
        StateText.Text = s.ScanId is null ? "No scan yet" : $"{s.Kind} scan: {s.State}";
        CountsText.Text = s.ScanId is null
            ? "Use the tray menu to start a scan."
            : $"{s.FilesScanned:N0} scanned  ·  {s.FilesSkipped:N0} skipped  ·  {s.Errors:N0} errors  ·  {s.Detections} detections"
              + $"  ·  {s.Suspicious} suspicious"
              + (s.Message is null ? "" : $"  ·  {s.Message}");
        CurrentText.Text = running ? s.CurrentPath ?? "" : s.Target ?? "";
        Progress.IsIndeterminate = running;
        CancelButton.IsEnabled = running;

        // Reload the list only when the scan, its state or its counts change, not every second.
        var key = $"{s.ScanId}|{s.State}|{s.Detections}|{s.Suspicious}";
        if (forceDetections || key != _shownKey)
        {
            _shownKey = key;
            await ReloadDetections();
        }
    }

    private async Task ReloadDetections()
    {
        var list = await ServiceApi.TrySend(new PipeRequest(Commands.ListDetections, Limit: 200), quiet: true);
        if (list is { Ok: true })
        {
            var selectedId = Selected?.Id;
            var rows = list.DataAs<List<DetectionRecord>>()!
                .Select(d => d with { DetectedAt = d.DetectedAt.ToLocalTime() })
                .ToList();
            Detections.ItemsSource = rows;
            Detections.SelectedItem = rows.FirstOrDefault(d => d.Id == selectedId);
        }
    }

    private DetectionRecord? Selected => Detections.SelectedItem as DetectionRecord;

    private void Detections_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var d = Selected;
        bool reviewable = d?.Action == DetectionAction.Suspicious;
        QuarantineButton.IsEnabled = TrustButton.IsEnabled = reviewable;
        DetailsText.Text = d switch
        {
            null => "",
            // Hash and YARA detections carry no score; their details are a note, such as the file's signer.
            { Details: { } details, Score: null } => "Note: " + details,
            { Details: { } details } => $"Why it was flagged (score {d.Score}): {details}"
                + (reviewable ? "\nSuspicious files are not quarantined automatically. Quarantine it, or trust it if you know it is safe." : ""),
            { Error: { } error } => "Error: " + error,
            _ => "",
        };
    }

    private async void Quarantine_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } d)
        {
            return;
        }
        var confirm = MessageBox.Show(this, $"Move this file into quarantine?\n{d.Path}\n\nYou can restore it later from Quarantine.",
            "Quarantine file", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (confirm == MessageBoxResult.Yes)
        {
            ShowResult(await ServiceApi.TrySend(new PipeRequest(Commands.QuarantineDetection, Id: d.Id.ToString())), "Quarantined.");
            await ReloadDetections();
        }
    }

    private async void Trust_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } d)
        {
            return;
        }
        var confirm = MessageBox.Show(this,
            $"Trust this file?\n{d.Path}\n\nOnly do this if you know where it came from. Heuristics will stop reporting " +
            "this exact file; hash and YARA detections still apply. Remove it again with \"pav untrust\".",
            "Trust file", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (confirm == MessageBoxResult.Yes)
        {
            ShowResult(await ServiceApi.TrySend(new PipeRequest(Commands.TrustDetection, Id: d.Id.ToString())), "Trusted.");
            await ReloadDetections();
        }
    }

    private void ShowResult(PipeResponse? response, string success)
    {
        if (response is { Ok: false })
        {
            MessageBox.Show(this, response.Error, "PersonalAV", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        else if (response is not null)
        {
            ActionText.Text = success;
        }
    }

    private async void Cancel_Click(object sender, RoutedEventArgs e) =>
        await ServiceApi.TrySend(new PipeRequest(Commands.CancelScan));

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await Refresh(forceDetections: true);
}
