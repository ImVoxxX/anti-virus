using PeNet;

namespace PersonalAV.Core.Scanning;

/// <summary>Score (0-100) and the reasons behind it, such as ".text entropy 7.81".</summary>
public sealed record HeuristicResult(int Score, IReadOnlyList<string> Reasons)
{
    public string Details => string.Join("; ", Reasons);
}

/// <summary>
/// Scores Windows executables (PE files) on traits common in malware: packed or encrypted sections, imports used for
/// process injection or keylogging, a loader stub that resolves its imports at run time, an extension that hides the
/// file's real type, and a location users can write to. No single trait reaches <see cref="DefaultThreshold"/> on
/// its own except a disguised extension in a writable folder; the location only ever adds to other evidence.
/// A score is a reason to look at the file, never a reason to quarantine it automatically.
/// </summary>
public static class PeHeuristics
{
    public const int DefaultThreshold = 50;

    // Weights. Tests pin the combinations that do and don't reach the default threshold, so change them together.
    public const int PackedCodeSection = 30;
    public const int PackedDataSection = 20;
    public const int InjectionImports = 30;
    public const int KeyloggerImports = 15;
    public const int LoaderStubImports = 20;
    public const int ImportsCap = 40;
    public const int DisguisedExtension = 35;
    public const int NoExtension = 20;
    public const int TemporaryExtension = 10;
    public const int UserWritableFolder = 15;

    /// <summary>Compressed or encrypted data is close to 8 bits per byte; compiled code and plain data are well below.</summary>
    public const double HighEntropy = 7.2;
    /// <summary>Entropy over less data than this is too noisy to mean anything.</summary>
    public const int MinSectionBytes = 1024;

    private const uint ScnCntCode = 0x00000020;
    private const uint ScnMemExecute = 0x20000000;

    /// <summary>Extensions a PE file legitimately has.</summary>
    private static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".com", ".efi", ".mui", ".ax", ".acm", ".tsp",
        ".ime", ".node", ".pyd", ".winmd", ".mun", ".bpl", ".xll", ".wll", ".rll", ".tlb",
    };

    /// <summary>Installers and updaters routinely leave executables under these names.</summary>
    private static readonly HashSet<string> TemporaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".old", ".bak",
    };

    /// <summary>Document and media types that malware imitates with a double extension (invoice.pdf.exe).</summary>
    private static readonly HashSet<string> DecoyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".csv", ".jpg", ".jpeg", ".png",
        ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mov", ".wav", ".zip", ".rar", ".7z", ".htm", ".html",
    };

    private static readonly HashSet<string> InjectionApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
        "RtlCreateUserThread", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
    };

    /// <summary>
    /// Scores <paramref name="data"/>, the whole file read from <paramref name="path"/>. Returns null when it is not a
    /// PE file, or one too malformed to parse (that is for the hash and YARA engines to judge).
    /// </summary>
    public static HeuristicResult? Analyze(byte[] data, string path, UserWritableLocations locations)
    {
        if (data.Length < 64 || data[0] != (byte)'M' || data[1] != (byte)'Z')
        {
            return null;
        }

        int score = 0;
        var reasons = new List<string>();
        try
        {
            if (!PeFile.TryParse(data, out var pe) || pe is null)
            {
                return null;
            }
            score += ScoreSections(pe, data, reasons);
            score += ScoreImports(pe, reasons);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // PeNet throws assorted exceptions on corrupt headers; a file we cannot parse gets no heuristic verdict.
            return null;
        }
        score += ScoreExtension(Path.GetFileName(path), reasons);
        if (locations.Contains(path))
        {
            score += UserWritableFolder;
            reasons.Add("in a user-writable folder");
        }
        return new HeuristicResult(Math.Min(score, 100), reasons);
    }

    private static int ScoreSections(PeFile pe, byte[] data, List<string> reasons)
    {
        (string Name, double Entropy)? code = null, other = null;
        foreach (var section in pe.ImageSectionHeaders ?? [])
        {
            var name = section.Name?.TrimEnd('\0') ?? "";
            if (name.Equals(".rsrc", StringComparison.OrdinalIgnoreCase))
            {
                continue; // icons and images are compressed by nature
            }
            long start = section.PointerToRawData;
            long length = Math.Min((long)section.SizeOfRawData, data.Length - start);
            if (start <= 0 || start >= data.Length || length < MinSectionBytes)
            {
                continue;
            }
            var entropy = Entropy(data.AsSpan((int)start, (int)length));
            var characteristics = (uint)section.Characteristics;
            bool executable = (characteristics & (ScnCntCode | ScnMemExecute)) != 0;
            if (executable)
            {
                if (code is null || entropy > code.Value.Entropy) code = (name, entropy);
            }
            else if (other is null || entropy > other.Value.Entropy)
            {
                other = (name, entropy);
            }
        }

        if (code is { } c && c.Entropy >= HighEntropy)
        {
            reasons.Add($"packed or encrypted code ({Label(c.Name)} entropy {c.Entropy:0.00})");
            return PackedCodeSection;
        }
        if (other is { } o && o.Entropy >= HighEntropy)
        {
            reasons.Add($"packed or encrypted data ({Label(o.Name)} entropy {o.Entropy:0.00})");
            return PackedDataSection;
        }
        return 0;

        static string Label(string name) => name.Length == 0 ? "unnamed section" : name;
    }

    private static int ScoreImports(PeFile pe, List<string> reasons)
    {
        var imports = pe.ImportedFunctions ?? [];
        var names = imports
            .Select(i => i.Name)
            .Where(n => !string.IsNullOrEmpty(n))
            .Select(n => n!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        int score = 0;

        var injection = InjectionApis.Where(names.Contains).ToList();
        if (injection.Count >= 2)
        {
            score += InjectionImports;
            reasons.Add("process injection imports: " + string.Join(", ", injection));
        }

        if (names.Contains("GetAsyncKeyState")
            && (names.Contains("SetWindowsHookExA") || names.Contains("SetWindowsHookExW") || names.Contains("GetForegroundWindow")))
        {
            score += KeyloggerImports;
            reasons.Add("keylogging imports (GetAsyncKeyState)");
        }

        // A native program with code but (almost) no static imports resolves them at run time: typical of packers.
        // .NET assemblies import only mscoree, and resource-only DLLs have no entry point, so neither counts.
        bool hasCode = pe.ImageNtHeaders?.OptionalHeader.AddressOfEntryPoint is > 0;
        if (!pe.IsDotNet && hasCode)
        {
            if (imports.Length == 0)
            {
                score += LoaderStubImports;
                reasons.Add("no imports");
            }
            else if (imports.Length <= 5
                     && names.Contains("GetProcAddress")
                     && names.Any(n => n.StartsWith("LoadLibrary", StringComparison.OrdinalIgnoreCase)))
            {
                score += LoaderStubImports;
                reasons.Add($"only {imports.Length} imports, resolving the rest at run time (LoadLibrary/GetProcAddress)");
            }
        }

        return Math.Min(score, ImportsCap);
    }

    private static int ScoreExtension(string fileName, List<string> reasons)
    {
        var extension = Path.GetExtension(fileName);
        if (extension.Length == 0)
        {
            reasons.Add("executable without a file extension");
            return NoExtension;
        }
        if (TemporaryExtensions.Contains(extension))
        {
            reasons.Add($"executable named {extension}");
            return TemporaryExtension;
        }
        if (!PeExtensions.Contains(extension))
        {
            reasons.Add($"executable disguised with a {extension} extension");
            return DisguisedExtension;
        }
        var inner = Path.GetExtension(Path.GetFileNameWithoutExtension(fileName));
        if (DecoyExtensions.Contains(inner))
        {
            reasons.Add($"double extension {inner}{extension}");
            return DisguisedExtension;
        }
        return 0;
    }

    /// <summary>Shannon entropy in bits per byte: 0 for constant data, 8 for uniformly random data.</summary>
    internal static double Entropy(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return 0;
        }
        Span<int> counts = stackalloc int[256];
        foreach (var b in bytes)
        {
            counts[b]++;
        }
        double entropy = 0;
        double total = bytes.Length;
        foreach (var count in counts)
        {
            if (count > 0)
            {
                double p = count / total;
                entropy -= p * Math.Log2(p);
            }
        }
        return entropy;
    }
}
