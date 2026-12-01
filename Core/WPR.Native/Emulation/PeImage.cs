using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace WPR.Native.Emulation
{
    /// <summary>
    /// A mapped module: parses the PE32 (ARM) headers and copies sections into
    /// emulator memory, resolving relocations and cross-module imports.
    /// </summary>
    public sealed class PeImage
    {
        public string Path { get; }
        public string ModuleName { get; }
        public ulong ImageBase { get; private set; }
        public uint SizeOfImage { get; private set; }
        public ulong EntryPoint { get; private set; }
        public bool ThumbEntry { get; private set; }

        private readonly byte[] _raw;
        private readonly List<PeSection> _sections = new();

        public IReadOnlyList<PeSection> Sections => _sections;

        public readonly Dictionary<string, PeExport> ExportsByName = new(StringComparer.Ordinal);
        public readonly Dictionary<int, PeExport> ExportsByOrdinal = new();
        public readonly List<string> ImportDllNames = new();

        public readonly Dictionary<ulong, ImportThunk> ImportThunksBySlot = new();

        public PeImage(string path)
        {
            Path = path;
            ModuleName = System.IO.Path.GetFileNameWithoutExtension(path);
            _raw = File.ReadAllBytes(path);
            Parse();
        }

        private void Parse()
        {
            int peOffset = BitConverter.ToInt32(_raw, 0x3c);
            if (BitConverter.ToUInt16(_raw, peOffset) != 0x4550) // "PE"
                throw new InvalidDataException($"{ModuleName}: not a PE image");

            ushort machine = BitConverter.ToUInt16(_raw, peOffset + 4);
            if (machine != 0x01c4)
                throw new InvalidDataException($"{ModuleName}: not an ARM (Thumb-2) image (machine={machine:X})");

            int optionalOffset = peOffset + 24;
            ushort magic = BitConverter.ToUInt16(_raw, optionalOffset);
            if (magic != 0x10b)
                throw new InvalidDataException($"{ModuleName}: not PE32");

            ImageBase = BitConverter.ToUInt32(_raw, optionalOffset + 28);
            SizeOfImage = BitConverter.ToUInt32(_raw, optionalOffset + 56);
            uint entryRva = BitConverter.ToUInt32(_raw, optionalOffset + 16);
            EntryPoint = ImageBase + entryRva;
            ushort entryBit = BitConverter.ToUInt16(_raw, optionalOffset + 20); // DllCharacteristics
            ThumbEntry = (entryBit & 0x0040) == 0; // NO_SEH heuristic; real thumb bit lives in entryRva LSB
            ThumbEntry = (entryRva & 1) != 0;

            ushort numSections = BitConverter.ToUInt16(_raw, peOffset + 6);
            ushort optSize = BitConverter.ToUInt16(_raw, peOffset + 20);
            int sectionTable = optionalOffset + optSize;
            for (int i = 0; i < numSections; i++)
            {
                int off = sectionTable + i * 40;
                string name = Encoding.ASCII.GetString(_raw, off, 8).TrimEnd('\0');
                uint virtSize = BitConverter.ToUInt32(_raw, off + 8);
                uint virtAddr = BitConverter.ToUInt32(_raw, off + 12);
                uint rawSize = BitConverter.ToUInt32(_raw, off + 16);
                uint rawPtr = BitConverter.ToUInt32(_raw, off + 20);
                uint chars = BitConverter.ToUInt32(_raw, off + 36);
                _sections.Add(new PeSection(name, ImageBase + virtAddr, virtSize, rawPtr, rawSize, chars));
            }

            ParseExports(optionalOffset);
            ParseImports(optionalOffset);
        }

        private void ParseExports(int optionalOffset)
        {
            int dataDir = optionalOffset + 96;
            uint exportRva = BitConverter.ToUInt32(_raw, dataDir + 0 * 8);
            uint exportSize = BitConverter.ToUInt32(_raw, dataDir + 0 * 8 + 4);
            if (exportRva == 0) return;

            uint base_ = ReadU32(exportRva + 12);
            uint numNames = ReadU32(exportRva + 24);
            uint numFuncs = ReadU32(exportRva + 20);
            uint addrNames = Rva2Offset(ReadU32(exportRva + 32));
            uint addrFuncs = Rva2Offset(ReadU32(exportRva + 28));
            uint addrOrds = Rva2Offset(ReadU32(exportRva + 36));

            for (uint i = 0; i < numNames; i++)
            {
                uint nameRva = ReadU32((int)(addrNames + i * 4));
                string name = ReadCString((int)Rva2Offset(nameRva));
                ushort ordinalIdx = BitConverter.ToUInt16(_raw, (int)(addrOrds + i * 2));
                uint funcRva = ReadU32((int)(addrFuncs + ordinalIdx * 4));
                var exp = new PeExport(name, ImageBase + funcRva, (int)(base_ + ordinalIdx), (funcRva & 1) != 0);
                ExportsByName[name] = exp;
                ExportsByOrdinal[exp.Ordinal] = exp;
            }
            _ = numFuncs;
        }

        private void ParseImports(int optionalOffset)
        {
            int dataDir = optionalOffset + 96;
            uint importRva = BitConverter.ToUInt32(_raw, dataDir + 1 * 8);
            if (importRva == 0) return;

            int descOffset = (int)Rva2Offset(importRva);
            while (true)
            {
                uint nameRva = ReadU32(descOffset + 12);
                if (nameRva == 0) break;
                string dll = ReadCString((int)Rva2Offset(nameRva));
                ImportDllNames.Add(dll);
                uint firstThunkRva = ReadU32(descOffset + 16); // IAT
                uint origThunkRva = ReadU32(descOffset + 0);
                if (origThunkRva == 0) origThunkRva = firstThunkRva;

                int thunkIdx = 0;
                uint thunkRva = origThunkRva;
                while (true)
                {
                    uint thunkVal = ReadU32((int)Rva2Offset(thunkRva));
                    if (thunkVal == 0) break;
                    string? fname = null;
                    int ordinal = -1;
                    if ((thunkVal & 0x80000000) != 0)
                        ordinal = (int)(thunkVal & 0xFFFF);
                    else
                        fname = ReadCString((int)Rva2Offset(thunkVal) + 2);

                    ImportThunksBySlot[ImageBase + firstThunkRva + (uint)(4 * thunkIdx)] =
                        new ImportThunk(dll, fname, ordinal, thunkVal);
                    thunkIdx++;
                    thunkRva += 4;
                }
                descOffset += 20;
            }
        }

        private uint ReadU32(int offset) => BitConverter.ToUInt32(_raw, offset);

        private uint Rva2Offset(uint rva)
        {
            foreach (var s in _sections)
                if (rva >= s.Rva && rva < s.Rva + Math.Max(s.VirtualSize, s.RawSize))
                    return s.RawPointer + (rva - s.Rva);
            throw new InvalidDataException($"{ModuleName}: rva {rva:X} not in any section");
        }

        private string ReadCString(int offset)
        {
            int end = offset;
            while (end < _raw.Length && _raw[end] != 0) end++;
            return Encoding.ASCII.GetString(_raw, offset, end - offset);
        }

        /// <summary>Copy section contents (with padding) to the mapped image in emulator memory.</summary>
        public void LoadSections(Action<ulong, byte[]> writer)
        {
            foreach (var s in _sections)
            {
                if (s.RawSize == 0) continue;
                var data = new byte[s.VirtualSize == 0 ? s.RawSize : s.VirtualSize];
                int avail = (int)Math.Min((uint)_raw.Length - s.RawPointer, s.RawSize);
                if (avail > 0) Array.Copy(_raw, s.RawPointer, data, 0, avail);
                writer(s.VirtualAddress, data);
            }
        }

        /// <summary>Apply base relocations in emulated memory.</summary>
        public void ApplyRelocations(long delta, Func<ulong, byte[]> reader, Action<ulong, byte[]> writer)
        {
            int peOffset = BitConverter.ToInt32(_raw, 0x3c);
            int optionalOffset = peOffset + 24;
            int dataDir = optionalOffset + 96;
            uint relocRva = BitConverter.ToUInt32(_raw, dataDir + 5 * 8);
            uint relocSize = BitConverter.ToUInt32(_raw, dataDir + 5 * 8 + 4);
            if (relocRva == 0) return;

            int off = (int)Rva2Offset(relocRva);
            int endOff = off + (int)relocSize;
            while (off < endOff)
            {
                uint pageRva = ReadU32(off);
                uint blockSize = ReadU32(off + 4);
                if (blockSize == 0) break;
                for (uint i = 8; i < blockSize; i += 2)
                {
                    ushort entry = BitConverter.ToUInt16(_raw, off + (int)i);
                    int type = entry >> 12;
                    uint fixRva = pageRva + (entry & 0xFFF);
                    if (type == 0) continue;
                    if (type != 3) // HIGHLOW only expected in ARM PE32 images
                        throw new InvalidDataException($"{ModuleName}: unexpected reloc type {type}");
                    ulong va = ImageBase + fixRva;
                    var b = reader(va);
                    uint v = BitConverter.ToUInt32(b, 0);
                    v = unchecked((uint)(v + delta));
                    writer(va, BitConverter.GetBytes(v));
                }
                off += (int)blockSize;
            }
        }

        public bool IsMappedSection(ulong va)
        {
            foreach (var s in _sections)
                if (va >= s.VirtualAddress && va < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize))
                    return true;
            return false;
        }

        public PeExport? FindExport(string name) => ExportsByName.TryGetValue(name, out var e) ? e : null;
    }

    public sealed class PeSection
    {
        public string Name { get; }
        public ulong VirtualAddress { get; }
        public uint Rva => (uint)(VirtualAddress - 0);
        public uint VirtualSize { get; }
        public uint RawPointer { get; }
        public uint RawSize { get; }
        public uint Characteristics { get; }

        private readonly ulong _imageBase;

        public PeSection(string name, ulong virtualAddress, uint virtualSize, uint rawPointer, uint rawSize, uint characteristics)
        {
            Name = name;
            _imageBase = 0;
            VirtualAddress = virtualAddress;
            VirtualSize = virtualSize;
            RawPointer = rawPointer;
            RawSize = rawSize;
            Characteristics = characteristics;
        }

        public bool IsCode => (Characteristics & 0x20000000) != 0;
        public bool IsData => (Characteristics & 0x40000000) != 0;
    }

    public sealed class PeExport
    {
        public string Name { get; }
        public ulong Address { get; }
        public int Ordinal { get; }
        public bool Thumb { get; }

        public PeExport(string name, ulong address, int ordinal, bool thumb)
        {
            Name = name; Address = address; Ordinal = ordinal; Thumb = thumb;
        }
    }

    public sealed class ImportThunk
    {
        public string Dll { get; }
        public string? Function { get; }
        public int Ordinal { get; }
        public uint HintNameRva { get; }

        public ImportThunk(string dll, string? function, int ordinal, uint hintNameRva)
        {
            Dll = dll; Function = function; Ordinal = ordinal; HintNameRva = hintNameRva;
        }
    }
}
