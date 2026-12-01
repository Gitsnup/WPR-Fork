using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using WPR.Common;
using WPR.Native.Interop;

namespace WPR.Native.Emulation
{
    /// <summary>
    /// Hosts one native app inside an ARM emulator: memory layout, module loading,
    /// import resolution, HLE shim dispatch (via SVC), heap and calling convention helpers.
    /// </summary>
    public sealed class ArmProcess : IDisposable
    {
        // Flat memory map:
        //   0x00000000-0x00FFFFFF  shim space (generated import thunks, emulated structs)
        //   0x01000000-0x01FFFFFF  stack (main thread)
        //   0x02000000-0x02FFFFFF  heaps
        //   0x10000000-............ mapped modules (page aligned)
        //   0xE0000000-0xE0FFFFFF  TLS / thread info page
        public const ulong ShimBase = 0x00010000;
        public const ulong StackBase = 0x01000000;
        public const ulong StackSize = 0x100000;
        public const ulong HeapBase = 0x02000000;
        public const ulong HeapSize = 0x2000000;
        public const ulong ModuleBase = 0x10000000;
        public const ulong TlsBase = 0xE0000000;

        private readonly UnicornCpu _cpu;
        private readonly Dictionary<string, PeImage> _modules = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<ulong> _mappedRanges = new();
        private ulong _nextModuleAddress = ModuleBase;
        private ulong _shimCursor = ShimBase;

        private readonly List<IShimModule> _shims = new();

        private readonly List<ulong> _moduleOrder = new();

        public delegate void ShimHandler(ArmProcess proc, out uint returnValue);

        public IReadOnlyDictionary<string, PeImage> Modules => _modules;

        public UnicornCpu Cpu => _cpu;

        public string AppRoot { get; }

        private readonly Dictionary<ulong, ulong> _shimTrampolineForSlot = new();

        public event Action<string, string>? OnShimCall;

        public ArmProcess(string appRoot)
        {
            AppRoot = appRoot;
            _cpu = new UnicornCpu();

            _cpu.OnInterrupt = HandleInterrupt;
            _cpu.OnMemoryFault = HandleMemoryFault;

            Map(StackBase, StackSize, UnicornNative.UC_PROT_ALL);
            Map(HeapBase, HeapSize, UnicornNative.UC_PROT_ALL);
            Map(TlsBase, 0x10000, UnicornNative.UC_PROT_ALL);

            WriteRegister(UnicornNative.UC_ARM_REG_SP, StackBase + StackSize - 0x1000);
        }

        public void RegisterShim(IShimModule shim)
        {
            _shims.Add(shim);
        }

        private bool HandleMemoryFault(int type, ulong address, int size)
        {
            Log.Error(LogCategory.Native, $"Memory fault type={type} address={address:X8} size={size} pc={_cpu.Pc:X8}");
            return false;
        }

        private bool HandleInterrupt(int intno)
        {
            // SVC number is in R7 per the AAPCS/ARM EABI.
            ulong svc = ReadRegister(UnicornNative.UC_ARM_REG_R7);
            var pc = _cpu.Pc;

            if (svc == SyscallNumbers.ShimCall)
            {
                // The LR points back to the shim trampoline slot's +4 slot; the slot
                // value identifies the registered shim handler.
                ulong lr = ReadRegister(UnicornNative.UC_ARM_REG_LR);
                ulong slot = lr - 4;
                if (_shimTrampolineForSlot.TryGetValue(slot, out var handlerId))
                {
                    DispatchShim(handlerId);
                    // Return to the caller of the trampoline (skips the trampoline itself).
                    WriteRegister(UnicornNative.UC_ARM_REG_PC, ReadRegister(UnicornNative.UC_ARM_REG_LR));
                    return true;
                }
                Log.Error(LogCategory.Native, $"Shim call from unmapped slot {slot:X8} pc={pc:X8}");
                return false;
            }

            Log.Error(LogCategory.Native, $"Unhandled SVC {svc} at pc={pc:X8}");
            return false;
        }

        private void DispatchShim(ulong handlerId)
        {
            int idx = (int)(handlerId - 1);
            if (idx < 0 || idx >= _shims.Count)
            {
                Log.Error(LogCategory.Native, $"Shim handler id {handlerId} out of range");
                WriteRegister(UnicornNative.UC_ARM_REG_R0, 0);
                return;
            }
            OnShimCall?.Invoke(_shims[idx].Name, _shims[idx].PendingFunction ?? "?");
            _shims[idx].Dispatch(this);
        }

        public void Map(ulong address, ulong size, int perms)
        {
            if ((address & 0xFFF) != 0 || (size & 0xFFF) != 0)
                throw new InvalidOperationException($"Map not page aligned {address:X} {size:X}");
            if (!_mappedRanges.Add((address, size).GetHashCode()))
                return; // simplistic overlap guard; unicorn will error on duplicates anyway
            _cpu.Map(address, size, perms);
        }

        public bool IsMapped(ulong address)
        {
            foreach (var range in _mappedRanges)
            {
                _ = range;
            }
            return true;
        }

        // ---- memory helpers ----

        public void WriteMemory(ulong address, byte[] data) => _cpu.Write(address, data);

        public void WriteMemory(ulong address, IntPtr ptr, int size)
        {
            var bytes = new byte[size];
            Marshal.Copy(ptr, bytes, 0, size);
            _cpu.Write(address, bytes);
        }

        public byte[] ReadMemory(ulong address, int size) => _cpu.Read(address, (ulong)size);

        public void WriteU32(ulong address, uint value) => _cpu.Write(address, BitConverter.GetBytes(value));
        public void WriteU64(ulong address, ulong value) => _cpu.Write(address, BitConverter.GetBytes(value));

        public uint ReadU32(ulong address)
        {
            var b = _cpu.Read(address, 4);
            return BitConverter.ToUInt32(b, 0);
        }

        public ulong ReadU64(ulong address)
        {
            var b = _cpu.Read(address, 8);
            return BitConverter.ToUInt64(b, 0);
        }

        public void WriteCString(ulong address, string value)
        {
            var bytes = Encoding.ASCII.GetBytes(value + "\0");
            _cpu.Write(address, bytes);
        }

        public void WriteUnicodeString(ulong address, string value)
        {
            var bytes = Encoding.Unicode.GetBytes(value + "\0");
            _cpu.Write(address, bytes);
        }

        public string ReadCString(ulong address, int max = 4096)
        {
            var bytes = _cpu.Read(address, (ulong)max);
            int end = Array.IndexOf(bytes, (byte)0);
            if (end < 0) end = max;
            return Encoding.ASCII.GetString(bytes, 0, end);
        }

        public string ReadUnicodeString(ulong address, int maxChars = 4096)
        {
            var bytes = _cpu.Read(address, (ulong)(maxChars * 2));
            var s = Encoding.Unicode.GetString(bytes);
            int end = s.IndexOf('\0');
            return end < 0 ? s : s[..end];
        }

        public ulong ReadPointer(ulong address) => ReadU32(address);

        // ---- shim trampolines ----

        /// <summary>
        /// Registers a handler and allocates a trampoline: writing the slot value there and
        /// an SVC stub. The imported IAT slot will point to this trampoline.
        /// </summary>
        public ulong AllocateShimTrampoline(IShimModule module, string function)
        {
            ulong addr = _shimCursor;
            _shimCursor += 16;

            module.PendingFunction = function;
            _shims.Add(module); // temporarily so DispatchShim can find it by id
            ulong handlerId = (ulong)_shims.Count; // 1-based
            _shims.RemoveAt(_shims.Count - 1);

            // Trampoline:
            //   .word handlerId      ; slot data
            //   svc  #ShimCall       ; r7 = ShimCall
            //   bx   lr              ; return
            var code = new byte[12];
            BitConverter.GetBytes(handlerId).CopyTo(code, 0);
            // svc #0 encoded as 0xEF000000 | 0
            BitConverter.GetBytes(0xEF000000u).CopyTo(code, 4);
            // bx lr = 0xE12FFF1E
            BitConverter.GetBytes(0xE12FFF1Eu).CopyTo(code, 8);

            Map(ShimPageOf(addr), 0x1000, UnicornNative.UC_PROT_ALL);
            // ensure the containing page is mapped exactly once
            try { _cpu.Write(addr, code); }
            catch (EmulationStopException)
            {
                // map + retry
                Map(ShimPageOf(addr), 0x1000, UnicornNative.UC_PROT_ALL);
                _cpu.Write(addr, code);
            }
            _shimTrampolineForSlot[addr] = handlerId;
            return addr;
        }

        private static ulong ShimPageOf(ulong addr) => addr & ~0xFFFUL;

        // ---- module loading ----

        public PeImage LoadModule(string path)
        {
            if (_modules.TryGetValue(Path.GetFileName(path), out var existing))
                return existing;

            var image = new PeImage(path);
            ulong size = Round(image.SizeOfImage, 0x1000);
            ulong addr = _nextModuleAddress;
            _nextModuleAddress += size + 0x1000;

            Map(addr, size, UnicornNative.UC_PROT_ALL);
            long delta = (long)addr - (long)image.ImageBase;

            image.LoadSections((a, d) => _cpu.Write(addr + (a - image.ImageBase), d));
            if (delta != 0)
                image.ApplyRelocations(delta,
                    va => BitConverter.GetBytes(ReadU32(addr + (va - image.ImageBase))),
                    (va, dta) => _cpu.Write(addr + (va - image.ImageBase), dta));

            var loaded = new LoadedModule(image, addr, delta);
            _loadedModules[path] = loaded;
            _modules[image.ModuleName] = loaded.Image;
            _moduleOrder.Add(addr);

            // Resolve imports: point each IAT slot at a shim trampoline or a
            // forwarded export in an already-loaded module.
            foreach (var (slot, thunk) in image.ImportThunksBySlot)
            {
                ulong iat = addr + (slot - image.ImageBase);
                string fn = thunk.Function ?? $"#{thunk.Ordinal}";
                ulong target = ResolveImport(thunk.Dll, fn);
                if (target == 0)
                {
                    Log.Warn(LogCategory.Native, $"Unresolved import {thunk.Dll}!{fn} -> stub 0");
                    target = AllocateUnimplementedTrampoline(thunk.Dll, fn);
                }
                WriteU32(iat, (uint)target);
            }

            return loaded.Image;
        }

        private readonly Dictionary<string, LoadedModule> _loadedModules = new();
        private readonly Dictionary<string, ulong> _unimplementedTrampolines = new();

        private ulong AllocateUnimplementedTrampoline(string dll, string fn)
        {
            var key = dll + "!" + fn;
            if (_unimplementedTrampolines.TryGetValue(key, out var t))
                return t;
            var shim = new UnimplementedShimModule(dll, fn);
            RegisterShim(shim);
            var addr = AllocateShimTrampoline(shim, fn);
            _unimplementedTrampolines[key] = addr;
            return addr;
        }

        public ulong ResolveImport(string dll, string function)
        {
            // 1) Registered HLE shim?
            foreach (var shim in _shims)
                if (shim.Handles(dll, function))
                    return AllocateShimTrampoline(shim, function);

            // 2) Already loaded module?
            if (_modules.TryGetValue(Path.GetFileNameWithoutExtension(dll), out var mod))
            {
                var exp = mod.FindExport(function);
                if (exp != null)
                {
                    var loaded = FindLoadedByImage(mod)!;
                    var va = loaded.Base + (exp.Address - mod.ImageBase);
                    if (exp.Thumb) va |= 1;
                    return va;
                }
            }

            return 0;
        }

        private LoadedModule? FindLoadedByImage(PeImage image)
        {
            foreach (var lm in _loadedModules.Values)
                if (ReferenceEquals(lm.Image, image))
                    return lm;
            return null;
        }

        /// <summary>Call a function in emulated code and wait for return (stop on LR sentinel).</summary>
        public uint CallFunction(ulong address, params uint[] args)
        {
            for (int i = 0; i < args.Length && i < 4; i++)
                WriteRegister(UnicornNative.UC_ARM_REG_R0 + i, args[i]);
            if (args.Length > 4)
            {
                ulong sp = ReadRegister(UnicornNative.UC_ARM_REG_SP);
                for (int i = 4; i < args.Length; i++)
                {
                    sp -= 4;
                    WriteU32(sp, args[i]);
                }
                WriteRegister(UnicornNative.UC_ARM_REG_SP, sp);
            }

            // Sentinel return address: jump here terminates emulation.
            WriteRegister(UnicornNative.UC_ARM_REG_LR, (uint)ReturnSentinel);

            bool thumb = (address & 1) != 0;
            _cpu.Thumb = thumb;
            _cpu.Start(address & ~1UL, ReturnSentinel);
            return (uint)ReadRegister(UnicornNative.UC_ARM_REG_R0);
        }

        public const ulong ReturnSentinel = 0xFFFF0000;

        public void RunUntil(ulong address)
        {
            _cpu.Start(_cpu.Pc, address);
        }

        public ulong ReadRegister(int reg) => _cpu.ReadRegister(reg);
        public void WriteRegister(int reg, ulong value) => _cpu.WriteRegister(reg, value);

        // ---- simple bump allocator ----
        private ulong _heapCursor = HeapBase + 0x1000;

        public ulong HeapAlloc(ulong size, bool zero = true)
        {
            size = Round(size, 16);
            if (_heapCursor + size > HeapBase + HeapSize)
                throw new OutOfMemoryException("emulated heap exhausted");
            ulong addr = _heapCursor;
            _heapCursor += size;
            if (zero) ZeroMemory(addr, size);
            return addr;
        }

        private void ZeroMemory(ulong addr, ulong size)
        {
            var zero = new byte[size];
            _cpu.Write(addr, zero);
        }

        private static ulong Round(ulong value, ulong align) => (value + align - 1) & ~(align - 1);

        public void Dispose()
        {
            _cpu.Dispose();
        }

        private sealed record LoadedModule(PeImage Image, ulong Base, long Delta);

        public sealed class UnimplementedShimModule : IShimModule
        {
            private readonly string _dll;
            private readonly string _fn;

            public UnimplementedShimModule(string dll, string fn) { _dll = dll; _fn = fn; }

            public string Name => "unimplemented";
            public string? PendingFunction { get; set; }

            public bool Handles(string dll, string function) => false;

            public void Dispatch(ArmProcess proc)
            {
                Log.Error(LogCategory.Native, $"Unimplemented function called: {_dll}!{_fn}");
                proc.WriteRegister(UnicornNative.UC_ARM_REG_R0, 0);
            }
        }
    }

    public interface IShimModule
    {
        string Name { get; }
        /// <summary>Set by the dispatcher right before allocating a trampoline.</summary>
        string? PendingFunction { get; set; }

        bool Handles(string dll, string function);

        /// <summary>Called with R0.. containing arguments; write the return value to R0.</summary>
        void Dispatch(ArmProcess proc);
    }

    public static class SyscallNumbers
    {
        public const ulong ShimCall = 0x1999;
    }
}
