using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using PersonalAV.Core.Quarantine;

namespace PersonalAV.Core.Scanning;

/// <summary>What the user can do with a suspicious file after a scan: quarantine it, or trust it.</summary>
public sealed class DetectionActions
{
    private readonly AvDatabase _db;
    private readonly QuarantineStore _quarantine;
    private readonly ILogger _logger;

    public DetectionActions(AvDatabase db, QuarantineStore quarantine, ILogger<DetectionActions>? logger = null)
    {
        _db = db;
        _quarantine = quarantine;
        _logger = logger ?? NullLogger<DetectionActions>.Instance;
    }

    /// <summary>
    /// Quarantines the file of a suspicious detection. Refuses if the file is gone or no longer the one that was
    /// scanned, so a file that replaced it is never quarantined unseen.
    /// </summary>
    public QuarantineEntry QuarantineDetection(long id)
    {
        var detection = RequireSuspicious(id);
        string current;
        try
        {
            using var stream = new FileStream(detection.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            current = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (FileEnumerator.IsSkippable(ex))
        {
            throw new InvalidOperationException($"cannot read {detection.Path}: {ex.Message}", ex);
        }
        if (!string.Equals(current, detection.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{detection.Path} changed since it was scanned; scan it again first");
        }

        var entry = _quarantine.Quarantine(detection.Path, detection.ThreatName);
        _db.UpdateDetectionAction(id, DetectionAction.Quarantined, entry.Id);
        _logger.LogWarning("Quarantined suspicious file {Path} as {QuarantineId} at the user's request", detection.Path, entry.Id);
        return entry;
    }

    /// <summary>Puts the file's SHA-256 on the trusted list, so heuristics stop reporting it.</summary>
    public TrustedFile TrustDetection(long id)
    {
        var detection = RequireSuspicious(id);
        _db.AddTrusted(detection.Sha256!, detection.Path);
        _db.UpdateDetectionAction(id, DetectionAction.Trusted);
        _logger.LogWarning("Trusted {Path} ({Sha256}) at the user's request", detection.Path, detection.Sha256);
        return _db.ListTrusted().First(t => t.Sha256 == detection.Sha256!.ToLowerInvariant());
    }

    /// <summary>Removes a hash from the trusted list. Returns false if it was not on it.</summary>
    public bool Untrust(string sha256)
    {
        var removed = _db.RemoveTrusted(sha256.Trim());
        if (removed)
        {
            _logger.LogWarning("Removed {Sha256} from the trusted list", sha256);
        }
        return removed;
    }

    private DetectionRecord RequireSuspicious(long id)
    {
        var detection = _db.GetDetection(id) ?? throw new KeyNotFoundException($"No detection #{id}.");
        if (detection.Action != DetectionAction.Suspicious || detection.Sha256 is null)
        {
            throw new InvalidOperationException(
                $"detection #{id} is not a suspicious file waiting for review (it is {detection.Action})");
        }
        return detection;
    }
}
