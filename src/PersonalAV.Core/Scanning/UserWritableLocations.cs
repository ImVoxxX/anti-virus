namespace PersonalAV.Core.Scanning;

/// <summary>
/// Folders that ordinary users can write to, where malware usually lands: user profiles (including Public),
/// ProgramData and the Windows Temp folder. Path-based on purpose: it is cheap and predictable, and it only adds to a
/// heuristic score, so the odd writable folder it misses does not matter.
/// </summary>
public sealed class UserWritableLocations
{
    private readonly IReadOnlyList<string> _roots;

    public UserWritableLocations(IEnumerable<string> roots)
    {
        _roots = roots
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(r => Path.TrimEndingDirectorySeparator(Path.GetFullPath(r)) + Path.DirectorySeparatorChar)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public IReadOnlyList<string> Roots => _roots;

    /// <summary>Profiles of this machine's real users, plus the shared writable folders. Read once, at service start.</summary>
    public static UserWritableLocations ForThisMachine()
    {
        var roots = ScanTargets.UserProfiles().Select(p => p.Path).ToList();
        roots.Add(Environment.GetEnvironmentVariable("PUBLIC")
            ?? Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "Users", "Public"));
        roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        roots.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
        return new UserWritableLocations(roots);
    }

    public bool Contains(string path)
    {
        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
        return _roots.Any(root => full.StartsWith(root, StringComparison.OrdinalIgnoreCase));
    }
}
