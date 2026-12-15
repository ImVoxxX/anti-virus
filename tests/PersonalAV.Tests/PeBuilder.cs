using System.Text;

namespace PersonalAV.Tests;

/// <summary>
/// Builds small, valid PE32+ images in memory, with chosen sections and imports, so heuristics can be tested
/// without real malware. The images are never run.
/// </summary>
internal sealed class PeBuilder
{
    public const uint Code = 0x60000020;  // CNT_CODE | MEM_EXECUTE | MEM_READ
    public const uint Data = 0x40000040;  // CNT_INITIALIZED_DATA | MEM_READ

    private const int FileAlignment = 0x200;
    private const int SectionAlignment = 0x1000;
    private const int HeadersSize = 0x400;

    private readonly List<(string Name, byte[] Bytes, uint Characteristics)> _sections = new();
    private readonly List<(string Dll, string[] Functions)> _imports = new();
    private bool _entryPoint = true;

    /// <summary>Compiled code looks like this: structured, far from random (entropy around 4 bits/byte).</summary>
    public static byte[] PlainBytes(int length = 4096)
    {
        var pattern = new byte[] { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xD9, 0xE8, 0x00, 0x00, 0x90 };
        return Enumerable.Range(0, length).Select(i => pattern[i % pattern.Length]).ToArray();
    }

    /// <summary>Compressed or encrypted data: close to 8 bits/byte.</summary>
    public static byte[] RandomBytes(int length = 4096, int seed = 42)
    {
        var bytes = new byte[length];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    public PeBuilder Section(string name, byte[] bytes, uint characteristics = Data)
    {
        _sections.Add((name, bytes, characteristics));
        return this;
    }

    public PeBuilder Import(string dll, params string[] functions)
    {
        _imports.Add((dll, functions));
        return this;
    }

    /// <summary>Like a resource-only DLL: no code runs when it is loaded.</summary>
    public PeBuilder WithoutEntryPoint()
    {
        _entryPoint = false;
        return this;
    }

    /// <summary>An ordinary-looking program: plain code and a normal set of kernel32 imports.</summary>
    public static PeBuilder Ordinary() => new PeBuilder()
        .Section(".text", PlainBytes(), Code)
        .Import("kernel32.dll", "GetModuleHandleW", "ExitProcess", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle");

    public byte[] Build()
    {
        var sections = _sections.ToList();
        int sectionCount = sections.Count + (_imports.Count > 0 ? 1 : 0);

        // Lay out sections: file offsets aligned to FileAlignment, RVAs to SectionAlignment.
        var layout = new List<(string Name, byte[] Bytes, uint Characteristics, int Rva, int Offset)>();
        int rva = SectionAlignment, offset = HeadersSize;
        foreach (var (name, bytes, characteristics) in sections)
        {
            layout.Add((name, bytes, characteristics, rva, offset));
            rva += Align(Math.Max(bytes.Length, 1), SectionAlignment);
            offset += Align(bytes.Length, FileAlignment);
        }
        int importRva = 0, importSize = 0;
        if (_imports.Count > 0)
        {
            importRva = rva;
            var idata = BuildImports(importRva, out importSize);
            layout.Add((".idata", idata, 0xC0000040, rva, offset));
            rva += Align(idata.Length, SectionAlignment);
            offset += Align(idata.Length, FileAlignment);
        }
        int sizeOfImage = rva;
        int entry = _entryPoint ? layout.Where(s => (s.Characteristics & 0x20) != 0).Select(s => s.Rva).FirstOrDefault() : 0;

        var image = new byte[offset];
        using var w = new BinaryWriter(new MemoryStream(image));
        // DOS header: "MZ" and e_lfanew.
        w.Write((ushort)0x5A4D);
        w.Seek(0x3C, SeekOrigin.Begin);
        w.Write(0x40);
        // PE signature and COFF header.
        w.Seek(0x40, SeekOrigin.Begin);
        w.Write(0x00004550);
        w.Write((ushort)0x8664);           // Machine: x64
        w.Write((ushort)sectionCount);
        w.Write(0);                        // TimeDateStamp
        w.Write(0);                        // PointerToSymbolTable
        w.Write(0);                        // NumberOfSymbols
        w.Write((ushort)240);              // SizeOfOptionalHeader (PE32+)
        w.Write((ushort)0x0022);           // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        // Optional header (PE32+).
        w.Write((ushort)0x20B);
        w.Write((byte)14); w.Write((byte)0); // linker version
        w.Write(layout.Where(s => (s.Characteristics & 0x20) != 0).Sum(s => Align(s.Bytes.Length, FileAlignment))); // SizeOfCode
        w.Write(0); w.Write(0);            // SizeOfInitializedData, SizeOfUninitializedData
        w.Write(entry);                    // AddressOfEntryPoint
        w.Write(entry == 0 ? SectionAlignment : entry); // BaseOfCode
        w.Write(0x140000000UL);            // ImageBase
        w.Write(SectionAlignment);
        w.Write(FileAlignment);
        w.Write((ushort)6); w.Write((ushort)0); // OS version
        w.Write((ushort)0); w.Write((ushort)0); // image version
        w.Write((ushort)6); w.Write((ushort)0); // subsystem version
        w.Write(0);                        // Win32VersionValue
        w.Write(sizeOfImage);
        w.Write(HeadersSize);
        w.Write(0);                        // CheckSum
        w.Write((ushort)3);                // Subsystem: console
        w.Write((ushort)0x8160);           // DllCharacteristics: DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA | TS_AWARE
        w.Write(0x100000UL); w.Write(0x1000UL); w.Write(0x100000UL); w.Write(0x1000UL); // stack and heap
        w.Write(0);                        // LoaderFlags
        w.Write(16);                       // NumberOfRvaAndSizes
        for (int i = 0; i < 16; i++)
        {
            w.Write(i == 1 ? importRva : 0);
            w.Write(i == 1 ? importSize : 0);
        }
        // Section headers.
        foreach (var s in layout)
        {
            var name = new byte[8];
            Encoding.ASCII.GetBytes(s.Name, 0, Math.Min(8, s.Name.Length), name, 0);
            w.Write(name);
            w.Write(s.Bytes.Length);       // VirtualSize
            w.Write(s.Rva);
            w.Write(Align(s.Bytes.Length, FileAlignment)); // SizeOfRawData
            w.Write(s.Offset);             // PointerToRawData
            w.Write(0); w.Write(0);        // relocations, line numbers
            w.Write((ushort)0); w.Write((ushort)0);
            w.Write(s.Characteristics);
        }
        foreach (var s in layout)
        {
            s.Bytes.CopyTo(image, s.Offset);
        }
        return image;
    }

    /// <summary>Import descriptors, then per DLL its lookup table, address table, name and hint/name entries.</summary>
    private byte[] BuildImports(int baseRva, out int directorySize)
    {
        directorySize = (_imports.Count + 1) * 20;
        var body = new MemoryStream();
        var w = new BinaryWriter(body);
        w.Write(new byte[directorySize]);
        var descriptors = new List<(int Ilt, int Iat, int Name)>();
        foreach (var (dll, functions) in _imports)
        {
            // Hint/name entries first, so the thunk tables can point at them.
            var hintNames = new List<int>();
            foreach (var function in functions)
            {
                hintNames.Add(baseRva + (int)body.Position);
                w.Write((ushort)0);
                w.Write(Encoding.ASCII.GetBytes(function + "\0"));
                if (body.Position % 2 != 0) w.Write((byte)0);
            }
            int name = baseRva + (int)body.Position;
            w.Write(Encoding.ASCII.GetBytes(dll + "\0"));
            while (body.Position % 8 != 0) w.Write((byte)0);
            int ilt = baseRva + (int)body.Position;
            foreach (var h in hintNames) w.Write((ulong)h);
            w.Write(0UL);
            int iat = baseRva + (int)body.Position;
            foreach (var h in hintNames) w.Write((ulong)h);
            w.Write(0UL);
            descriptors.Add((ilt, iat, name));
        }
        body.Position = 0;
        foreach (var (ilt, iat, name) in descriptors)
        {
            w.Write(ilt);   // OriginalFirstThunk
            w.Write(0);     // TimeDateStamp
            w.Write(0);     // ForwarderChain
            w.Write(name);
            w.Write(iat);   // FirstThunk
        }
        return body.ToArray();
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) / alignment * alignment;
}
