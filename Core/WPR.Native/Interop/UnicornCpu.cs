using System;
using System.Runtime.InteropServices;
using WPR.Common;

namespace WPR.Native.Interop
{
    /// <summary>
    /// Managed wrapper around the unicorn ARMv7 emulator instance.
    /// </summary>
    public sealed class UnicornCpu : IDisposable
    {
        private IntPtr _uc;
        private bool _thumb;

        private readonly UnicornNative.CodeHookDelegate _codeHook;
        private readonly UnicornNative.IntrHookDelegate _intrHook;
        private readonly UnicornNative.MemHookDelegate _memHook;

        public Action<ulong, uint>? OnInstruction { get; set; }
        public Func<int, bool>? OnInterrupt { get; set; }
        public Func<int, ulong, int, bool>? OnMemoryFault { get; set; }

        public UnicornCpu(bool enableVfp = true)
        {
            _codeHook = CodeHookThunk;
            _intrHook = IntrHookThunk;
            _memHook = MemHookThunk;

            Check(UnicornNative.uc_open(UnicornNative.UC_ARCH_ARM, UnicornNative.UC_MODE_ARM, out _uc), "uc_open");
            if (enableVfp)
            {
                int model = UnicornNative.UC_CPU_ARM_CORTEX_A15;
                Check(UnicornNative.uc_ctl(_uc, UnicornNative.UC_CTL_CPU_MODEL, ref model), "uc_ctl(CPU_MODEL)");
            }
            IntPtr h;
            Check(UnicornNative.uc_hook_add(_uc, out h, UnicornNative.UC_HOOK_CODE,
                Marshal.GetFunctionPointerForDelegate(_codeHook), IntPtr.Zero, 1, ulong.MaxValue), "hook code");
            Check(UnicornNative.uc_hook_add(_uc, out h, UnicornNative.UC_HOOK_INTR,
                Marshal.GetFunctionPointerForDelegate(_intrHook), IntPtr.Zero, 1, ulong.MaxValue), "hook intr");
            Check(UnicornNative.uc_hook_add(_uc, out h, UnicornNative.UC_HOOK_MEM_INVALID,
                Marshal.GetFunctionPointerForDelegate(_memHook), IntPtr.Zero, 1, ulong.MaxValue), "hook mem");
        }

        public IntPtr Handle => _uc;

        private static void Check(int err, string what)
        {
            if (err != UnicornNative.UC_ERR_OK)
                throw new InvalidOperationException($"unicorn {what} failed: error {err}");
        }

        public void Map(ulong address, ulong size, int perms)
        {
            Check(UnicornNative.uc_mem_map(_uc, address, size, perms), $"uc_mem_map {address:X}");
        }

        public void Write(ulong address, byte[] data)
        {
            Check(UnicornNative.uc_mem_write(_uc, address, data, (ulong)data.Length), $"uc_mem_write {address:X}");
        }

        public void Write(ulong address, IntPtr data, ulong size)
        {
            Check(UnicornNative.uc_mem_write(_uc, address, ReadBytes(address, 0), 0), "unused");
        }

        public byte[] Read(ulong address, ulong size)
        {
            var buf = new byte[size];
            Check(UnicornNative.uc_mem_read(_uc, address, buf, size), $"uc_mem_read {address:X}");
            return buf;
        }

        public void Read(ulong address, byte[] buffer, int offset, int count)
        {
            var gch = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            try
            {
                Check(UnicornNative.uc_mem_read(_uc, address, gch.AddrOfPinnedObject() + offset, (ulong)count),
                    $"uc_mem_read {address:X}");
            }
            finally
            {
                gch.Free();
            }
        }

        private static byte[] ReadBytes(ulong address, int dummy) => new byte[0];

        public ulong ReadRegister(int reg)
        {
            ulong v = 0;
            Check(UnicornNative.uc_reg_read(_uc, reg, ref v), $"uc_reg_read {reg}");
            return v;
        }

        public void WriteRegister(int reg, ulong value)
        {
            Check(UnicornNative.uc_reg_write(_uc, reg, ref value), $"uc_reg_write {reg}");
        }

        public bool Thumb
        {
            get => _thumb;
            set
            {
                _thumb = value;
                // CPSR T bit (bit 5)
                ulong cpsr = ReadRegister(UnicornNative.UC_ARM_REG_CPSR);
                cpsr = value ? (cpsr | (1UL << 5)) : (cpsr & ~(1UL << 5));
                WriteRegister(UnicornNative.UC_ARM_REG_CPSR, cpsr);
            }
        }

        public ulong Pc => ReadRegister(UnicornNative.UC_ARM_REG_PC);

        public void Start(ulong begin, ulong until = 0, ulong timeout = 0, ulong count = 0)
        {
            int err = UnicornNative.uc_emu_start(_uc, begin | (_thumb ? 1UL : 0UL), until, timeout, count);
            if (err != UnicornNative.UC_ERR_OK)
                throw new EmulationStopException(err, Pc);
        }

        public void Stop()
        {
            UnicornNative.uc_emu_stop(_uc);
        }

        private void CodeHookThunk(IntPtr uc, ulong address, uint size, IntPtr user_data)
            => OnInstruction?.Invoke(address, size);

        private bool IntrHookThunk(IntPtr uc, int intno, IntPtr user_data)
        {
            if (intno == 2)
            {
                // SVC exception: let the emulator's syscall handler decide whether to halt.
                return OnInterrupt?.Invoke(intno) ?? false;
            }
            Log.Error(LogCategory.Native, $"Unhandled CPU exception {intno} at PC {Pc:X8}");
            return false;
        }

        private bool MemHookThunk(IntPtr uc, int type, ulong address, int size, long value, IntPtr user_data)
            => OnMemoryFault?.Invoke(type, address, size) ?? false;

        public void Dispose()
        {
            if (_uc != IntPtr.Zero)
            {
                UnicornNative.uc_close(_uc);
                _uc = IntPtr.Zero;
            }
        }
    }

    public class EmulationStopException : Exception
    {
        public int UnicornError { get; }
        public ulong Pc { get; }

        public EmulationStopException(int error, ulong pc) : base($"unicorn stopped: error {error} at PC {pc:X8}")
        {
            UnicornError = error;
            Pc = pc;
        }
    }
}
