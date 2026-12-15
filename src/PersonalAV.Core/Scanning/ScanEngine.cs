using System.Security.Cryptography;

namespace PersonalAV.Core.Scanning;

/// <summary>
/// Scans one file: SHA-256 against the blocklist, then YARA over the same bytes, then (for executables that neither
/// matched) the PE heuristics, which can only make a file suspicious, never detected.
/// A trusted signature from any publisher stops a heuristic flag; only a Microsoft signature stops a hash or YARA
/// detection.
/// </summary>
public sealed class ScanEngine
{
    public const long DefaultMaxFileSize = 100L * 1024 * 1024;
    public const string HeuristicEngine = "heuristic";
    public const string HeuristicThreatName = "Heuristic.Suspicious";

    private readonly AvDatabase _db;
    private readonly YaraRuleSet _yara;
    private readonly HeuristicOptions _heuristics;
    private readonly UserWritableLocations _writable;
    private readonly Func<string, TrustedSignature?> _signature;

    public ScanEngine(AvDatabase db, YaraRuleSet yara, long maxFileSize = DefaultMaxFileSize,
        HeuristicOptions? heuristics = null, UserWritableLocations? writableLocations = null)
        : this(db, yara, maxFileSize, heuristics, writableLocations, SignatureCheck.Check)
    {
    }

    /// <param name="signatureCheck">Replaces <see cref="SignatureCheck.Check"/>; tests use it to fake signatures.</param>
    internal ScanEngine(AvDatabase db, YaraRuleSet yara, long maxFileSize, HeuristicOptions? heuristics,
        UserWritableLocations? writableLocations, Func<string, TrustedSignature?> signatureCheck)
    {
        _db = db;
        _yara = yara;
        MaxFileSize = maxFileSize;
        _heuristics = heuristics ?? new HeuristicOptions();
        _writable = writableLocations ?? UserWritableLocations.ForThisMachine();
        _signature = signatureCheck;
    }

    public long MaxFileSize { get; }

    public FileVerdict ScanFile(string path)
    {
        byte[] data;
        try
        {
            // Share everything so scanning never blocks the owner of the file.
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, bufferSize: 1, FileOptions.SequentialScan);
            var length = stream.Length;
            if (length > MaxFileSize)
            {
                return FileVerdict.Skipped(path, $"larger than {MaxFileSize / (1024 * 1024)} MB");
            }
            data = new byte[length];
            stream.ReadExactly(data);
        }
        catch (Exception ex) when (FileEnumerator.IsSkippable(ex) || ex is EndOfStreamException)
        {
            return FileVerdict.Skipped(path, ex.Message);
        }

        var sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var hashThreat = _db.LookupHash(sha256);
        if (hashThreat is not null)
        {
            return Detected(path, sha256, hashThreat, "hash");
        }

        try
        {
            var matches = _yara.Match(data);
            if (matches.Count > 0)
            {
                return Detected(path, sha256, "Yara." + matches[0], "yara");
            }
        }
        catch (Exception ex)
        {
            return new FileVerdict(path, VerdictKind.Error, sha256, Reason: "yara: " + ex.Message);
        }

        return Heuristics(path, data, sha256) ?? new FileVerdict(path, VerdictKind.Clean, sha256);
    }

    /// <summary>
    /// Suspicious verdict for an executable that scores at or over the threshold, unless the user trusted it or it
    /// carries a trusted signature (checked last, because it is slow). Null when there is nothing to report.
    /// </summary>
    private FileVerdict? Heuristics(string path, byte[] data, string sha256)
    {
        if (!_heuristics.Enabled)
        {
            return null;
        }
        var result = PeHeuristics.Analyze(data, path, _writable);
        if (result is null || result.Score < _heuristics.Threshold || _db.IsTrusted(sha256))
        {
            return null;
        }
        var signature = _signature(path);
        return signature is null
            ? new FileVerdict(path, VerdictKind.Suspicious, sha256, HeuristicThreatName, HeuristicEngine,
                Score: result.Score, Details: result.Details)
            : new FileVerdict(path, VerdictKind.Clean, sha256, HeuristicThreatName, HeuristicEngine,
                $"heuristic score {result.Score} ignored: {signature.Description}", result.Score, result.Details);
    }

    /// <summary>
    /// A match on a file signed by Microsoft is reported as clean, with the reason: hash feeds such as MalwareBazaar
    /// contain genuine Windows files, and quarantining those breaks the system. Any other signature does not exempt
    /// a match (certificates get stolen or bought for malware), but is named in the reason so the user can see it.
    /// </summary>
    private FileVerdict Detected(string path, string sha256, string threatName, string engine)
    {
        var signature = _signature(path);
        return signature switch
        {
            null => new FileVerdict(path, VerdictKind.Detected, sha256, threatName, engine),
            { IsMicrosoft: true } => new FileVerdict(path, VerdictKind.Clean, sha256, threatName, engine,
                $"{threatName} ignored: {signature.Description}"),
            _ => new FileVerdict(path, VerdictKind.Detected, sha256, threatName, engine,
                $"{signature.Description}, which does not exempt hash and YARA matches"),
        };
    }
}
