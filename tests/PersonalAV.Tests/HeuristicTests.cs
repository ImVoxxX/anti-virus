using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PersonalAV.Core;
using PersonalAV.Core.Scanning;

namespace PersonalAV.Tests;

public sealed class HeuristicTests : IDisposable
{
    private readonly TestEnvironment _env = new();

    public void Dispose() => _env.Dispose();

    private string Write(string folder, string name, byte[] bytes)
    {
        var path = Path.Combine(folder, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private HeuristicResult Analyze(string path) =>
        PeHeuristics.Analyze(File.ReadAllBytes(path), path, _env.WritableLocations)
        ?? throw new Xunit.Sdk.XunitException("expected a PE file");

    /// <summary>Packed code plus a LoadLibrary/GetProcAddress stub: 30 + 20, plus 15 when in a writable folder.</summary>
    private static byte[] PackedLoader() => new PeBuilder()
        .Section("UPX1", PeBuilder.RandomBytes(), PeBuilder.Code)
        .Import("kernel32.dll", "LoadLibraryA", "GetProcAddress", "VirtualProtect")
        .Build();

    [Fact]
    public void Entropy_ranges_from_constant_to_uniform()
    {
        Assert.Equal(0, PeHeuristics.Entropy(new byte[4096]));
        Assert.Equal(8, PeHeuristics.Entropy(Enumerable.Range(0, 256 * 16).Select(i => (byte)i).ToArray()), precision: 6);
        Assert.True(PeHeuristics.Entropy(PeBuilder.PlainBytes()) < 5);
        Assert.True(PeHeuristics.Entropy(PeBuilder.RandomBytes()) > 7.9);
    }

    [Fact]
    public void Ordinary_program_scores_zero_and_is_clean()
    {
        var path = Write(_env.Work, "tool.exe", PeBuilder.Ordinary().Build());

        var result = Analyze(path);
        var verdict = _env.Engine.ScanFile(path);

        Assert.Equal(0, result.Score);
        Assert.Empty(result.Reasons);
        Assert.Equal(VerdictKind.Clean, verdict.Kind);
        Assert.Null(verdict.Reason);
    }

    [Fact]
    public void Non_pe_and_malformed_files_get_no_heuristic_verdict()
    {
        var text = _env.WriteFile("notes.txt", "MZ is just text here, not a program");
        var garbage = Write(_env.Writable, "garbage.exe", [(byte)'M', (byte)'Z', .. PeBuilder.RandomBytes(2048)]);
        var truncated = Write(_env.Writable, "truncated.exe", PackedLoader()[..300]);

        foreach (var path in new[] { text, garbage, truncated })
        {
            Assert.Equal(VerdictKind.Clean, _env.Engine.ScanFile(path).Kind);
        }
        Assert.Null(PeHeuristics.Analyze(File.ReadAllBytes(text), text, _env.WritableLocations));
    }

    [Fact]
    public void Packed_program_alone_stays_below_the_threshold()
    {
        var packed = new PeBuilder()
            .Section(".text", PeBuilder.RandomBytes(), PeBuilder.Code)
            .Import("kernel32.dll", "GetModuleHandleW", "ExitProcess", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle")
            .Build();
        var path = Write(_env.Writable, "packed.exe", packed);

        var result = Analyze(path);

        Assert.Equal(PeHeuristics.PackedCodeSection + PeHeuristics.UserWritableFolder, result.Score);
        Assert.True(result.Score < PeHeuristics.DefaultThreshold);
        Assert.Contains(result.Reasons, r => r.Contains(".text entropy"));
        Assert.Equal(VerdictKind.Clean, _env.Engine.ScanFile(path).Kind);
    }

    [Fact]
    public void High_entropy_resources_do_not_count()
    {
        var bytes = PeBuilder.Ordinary().Section(".rsrc", PeBuilder.RandomBytes()).Build();

        Assert.Equal(0, Analyze(Write(_env.Work, "icons.exe", bytes)).Score);
    }

    [Fact]
    public void Packed_loader_stub_in_a_writable_folder_is_suspicious()
    {
        var path = Write(_env.Writable, "setup.exe", PackedLoader());

        var verdict = _env.Engine.ScanFile(path);

        Assert.Equal(VerdictKind.Suspicious, verdict.Kind);
        Assert.Equal(ScanEngine.HeuristicEngine, verdict.Engine);
        Assert.Equal(ScanEngine.HeuristicThreatName, verdict.ThreatName);
        Assert.Equal(PeHeuristics.PackedCodeSection + PeHeuristics.LoaderStubImports + PeHeuristics.UserWritableFolder, verdict.Score);
        Assert.Contains("UPX1 entropy", verdict.Details);
        Assert.Contains("LoadLibrary/GetProcAddress", verdict.Details);
        Assert.Contains("user-writable", verdict.Details);
    }

    [Fact]
    public void Double_extension_reaches_the_threshold_only_in_a_writable_folder()
    {
        var bytes = PeBuilder.Ordinary().Build();
        var writable = Write(_env.Writable, "invoice.pdf.exe", bytes);
        var elsewhere = Write(_env.Work, "invoice.pdf.exe", bytes);

        var flagged = _env.Engine.ScanFile(writable);

        Assert.Equal(VerdictKind.Suspicious, flagged.Kind);
        Assert.Equal(PeHeuristics.DefaultThreshold, flagged.Score);
        Assert.Contains("double extension .pdf.exe", flagged.Details);
        Assert.Equal(VerdictKind.Clean, _env.Engine.ScanFile(elsewhere).Kind);
    }

    [Theory]
    [InlineData("photo.jpg", PeHeuristics.DisguisedExtension)]
    [InlineData("report", PeHeuristics.NoExtension)]
    [InlineData("is-ABC12.tmp", PeHeuristics.TemporaryExtension)]
    [InlineData("plugin.node", 0)]
    [InlineData("Setup.1.2.3.exe", 0)]
    public void Extension_is_scored_against_the_pe_content(string name, int expected)
    {
        var path = Write(_env.Work, name, PeBuilder.Ordinary().Build());

        Assert.Equal(expected, Analyze(path).Score);
    }

    [Fact]
    public void Injection_and_keylogging_imports_are_scored_and_capped()
    {
        var injector = PeBuilder.Ordinary()
            .Import("user32.dll", "GetAsyncKeyState", "GetForegroundWindow")
            .Import("kernel32.dll", "OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")
            .Build();
        var oneApi = PeBuilder.Ordinary().Import("kernel32.dll", "WriteProcessMemory").Build();

        var result = Analyze(Write(_env.Work, "injector.exe", injector));

        Assert.Equal(PeHeuristics.ImportsCap, result.Score);
        Assert.Contains(result.Reasons, r => r.Contains("VirtualAllocEx") && r.Contains("CreateRemoteThread"));
        Assert.Contains(result.Reasons, r => r.Contains("keylogging"));
        // Debuggers and installers use one of these on its own; it takes two to look like injection.
        Assert.Equal(0, Analyze(Write(_env.Work, "updater.exe", oneApi)).Score);
    }

    [Fact]
    public void Resource_only_dll_without_imports_is_not_a_loader_stub()
    {
        var resources = new PeBuilder().Section(".rdata", PeBuilder.PlainBytes()).WithoutEntryPoint().Build();
        var stub = new PeBuilder().Section(".text", PeBuilder.PlainBytes(), PeBuilder.Code).Build();

        Assert.Equal(0, Analyze(Write(_env.Work, "strings.dll", resources)).Score);
        Assert.Equal(PeHeuristics.LoaderStubImports, Analyze(Write(_env.Work, "stub.exe", stub)).Score);
    }

    [Fact]
    public void Trusted_signature_exempts_a_file_over_the_threshold()
    {
        // A genuine catalog-signed Windows program, disguised as a text file in a writable folder: 35 + 15.
        var copy = Path.Combine(_env.Writable, "where.txt");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), copy);

        var result = Analyze(copy);
        var verdict = _env.Engine.ScanFile(copy);

        Assert.True(result.Score >= PeHeuristics.DefaultThreshold);
        Assert.Equal(VerdictKind.Clean, verdict.Kind);
        Assert.Contains("heuristic score", verdict.Reason);
        Assert.Contains("catalog-signed", verdict.Reason);
    }

    [Fact]
    public void Any_trusted_publisher_exempts_a_file_over_the_threshold()
    {
        var engine = new ScanEngine(_env.Db, _env.Yara, 1024 * 1024, null, _env.WritableLocations,
            _ => new TrustedSignature("signed by CN=Some Vendor", IsMicrosoft: false));
        var path = Write(_env.Writable, "setup.exe", PackedLoader());

        var verdict = engine.ScanFile(path);

        Assert.Equal(VerdictKind.Clean, verdict.Kind);
        Assert.Contains("CN=Some Vendor", verdict.Reason);
    }

    [Fact]
    public void Hash_and_yara_detections_win_over_heuristics()
    {
        var path = Write(_env.Writable, "setup.exe", PackedLoader());
        var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
        _env.Db.ImportHashes(new[] { (sha, (string?)"Test.Hash") }, "test");
        _env.Db.AddTrusted(sha, path); // trusting only silences heuristics

        var verdict = _env.Engine.ScanFile(path);

        Assert.Equal(VerdictKind.Detected, verdict.Kind);
        Assert.Equal("hash", verdict.Engine);
    }

    [Fact]
    public void Heuristics_can_be_turned_off_or_made_stricter()
    {
        var path = Write(_env.Writable, "setup.exe", PackedLoader());
        var off = new ScanEngine(_env.Db, _env.Yara, heuristics: new HeuristicOptions { Enabled = false },
            writableLocations: _env.WritableLocations);
        var strict = new ScanEngine(_env.Db, _env.Yara, heuristics: new HeuristicOptions { Threshold = 90 },
            writableLocations: _env.WritableLocations);

        Assert.Equal(VerdictKind.Clean, off.ScanFile(path).Kind);
        Assert.Equal(VerdictKind.Clean, strict.ScanFile(path).Kind);
    }

    [Fact]
    public async Task Scan_reports_suspicious_files_without_quarantining_them()
    {
        var path = Write(_env.Writable, "setup.exe", PackedLoader());
        var scans = new ScanCoordinator(_env.Engine, _env.Quarantine, _env.Db, _env.Paths);

        Assert.NotNull(scans.TryStart(ScanKind.Path, _env.Work, out _));
        await scans.WaitAsync();
        var status = scans.GetStatus();
        var detection = Assert.Single(_env.Db.ListDetections());

        Assert.Equal(ScanState.Completed, status.State);
        Assert.Equal(1, status.Suspicious);
        Assert.Equal(0, status.Detections);
        Assert.True(File.Exists(path));
        Assert.Empty(_env.Quarantine.List());
        Assert.Equal(DetectionAction.Suspicious, detection.Action);
        Assert.Equal(path, detection.Path);
        Assert.Equal(65, detection.Score);
        Assert.Contains("entropy", detection.Details);
    }

    [Fact]
    public void Trusting_silences_heuristics_until_untrusted()
    {
        var path = Write(_env.Writable, "setup.exe", PackedLoader());
        var actions = new DetectionActions(_env.Db, _env.Quarantine);
        var id = RecordSuspicious(path);

        var trusted = actions.TrustDetection(id);

        Assert.Equal(path, trusted.Path);
        Assert.Equal(DetectionAction.Trusted, _env.Db.GetDetection(id)!.Action);
        Assert.Equal(VerdictKind.Clean, _env.Engine.ScanFile(path).Kind);
        Assert.Throws<InvalidOperationException>(() => actions.TrustDetection(id)); // already handled

        Assert.True(actions.Untrust(trusted.Sha256.ToUpperInvariant()));
        Assert.False(actions.Untrust(trusted.Sha256));
        Assert.Equal(VerdictKind.Suspicious, _env.Engine.ScanFile(path).Kind);
    }

    [Fact]
    public void Suspicious_file_can_be_quarantined_and_restored()
    {
        var bytes = PackedLoader();
        var path = Write(_env.Writable, "setup.exe", bytes);
        var actions = new DetectionActions(_env.Db, _env.Quarantine);
        var id = RecordSuspicious(path);

        var entry = actions.QuarantineDetection(id);

        Assert.False(File.Exists(path));
        Assert.Equal(DetectionAction.Quarantined, _env.Db.GetDetection(id)!.Action);
        Assert.Equal(entry.Id, _env.Db.GetDetection(id)!.QuarantineId);
        Assert.Equal(ScanEngine.HeuristicThreatName, entry.ThreatName);
        Assert.Equal(path, _env.Quarantine.Restore(entry.Id));
        Assert.Equal(bytes, File.ReadAllBytes(path));
    }

    [Fact]
    public void Manual_quarantine_refuses_changed_files_and_other_detections()
    {
        var path = Write(_env.Writable, "setup.exe", PackedLoader());
        var actions = new DetectionActions(_env.Db, _env.Quarantine);
        var id = RecordSuspicious(path);
        File.AppendAllText(path, "changed");
        var hashDetection = _env.Db.AddDetection(new DetectionRecord
        {
            Path = path, Sha256 = "00", ThreatName = "Test.Hash", Engine = "hash", Action = DetectionAction.Quarantined,
        });

        var changed = Assert.Throws<InvalidOperationException>(() => actions.QuarantineDetection(id));
        Assert.Contains("changed since it was scanned", changed.Message);
        Assert.Throws<InvalidOperationException>(() => actions.QuarantineDetection(hashDetection));
        Assert.Throws<KeyNotFoundException>(() => actions.QuarantineDetection(999_999));
        Assert.True(File.Exists(path));
        Assert.Empty(_env.Quarantine.List());
    }

    [Fact]
    public void Database_from_an_older_version_gains_the_new_columns()
    {
        var dbPath = Path.Combine(_env.Root, "old.db");
        using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, path TEXT NOT NULL, sha256 TEXT,
                    threat_name TEXT NOT NULL, engine TEXT NOT NULL, detected_at TEXT NOT NULL, action TEXT NOT NULL,
                    quarantine_id TEXT, error TEXT);
                INSERT INTO detections (path, threat_name, engine, detected_at, action)
                VALUES ('C:\old.exe', 'EICAR-Test-File', 'hash', '2026-01-01T00:00:00.0000000Z', 'Quarantined');
                """;
            cmd.ExecuteNonQuery();
        }
        SqliteConnection.ClearAllPools();

        var db = new AvDatabase(dbPath);
        db.Initialize();
        db.Initialize(); // idempotent
        db.AddDetection(new DetectionRecord
        {
            Path = "C:\\new.exe", ThreatName = ScanEngine.HeuristicThreatName, Engine = ScanEngine.HeuristicEngine,
            Action = DetectionAction.Suspicious, Score = 60, Details = "why",
        });

        var rows = db.ListDetections();
        Assert.Equal(2, rows.Count);
        Assert.Equal((60, "why"), (rows[0].Score!.Value, rows[0].Details));
        Assert.Null(rows[1].Score);
        Assert.Equal("C:\\old.exe", rows[1].Path);
    }

    /// <summary>Scans the file and stores its suspicious verdict the way the coordinator does.</summary>
    private long RecordSuspicious(string path)
    {
        var verdict = _env.Engine.ScanFile(path);
        Assert.Equal(VerdictKind.Suspicious, verdict.Kind);
        return _env.Db.AddDetection(new DetectionRecord
        {
            Path = path, Sha256 = verdict.Sha256, ThreatName = verdict.ThreatName!, Engine = verdict.Engine!,
            DetectedAt = DateTimeOffset.UtcNow, Action = DetectionAction.Suspicious, Score = verdict.Score, Details = verdict.Details,
        });
    }
}
