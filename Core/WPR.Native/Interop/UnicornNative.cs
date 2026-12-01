using System;
using System.Runtime.InteropServices;

namespace WPR.Native.Interop
{
    internal static class UnicornNative
    {
        private const string UnicornLib = "unicorn";
        public const int UC_ARCH_ARM = 1;
        public const int UC_MODE_ARM = 0;
        public const int UC_MODE_THUMB = 1 << 4;
        public const int UC_MODE_V8 = 1 << 6;
        public const int UC_CTL_CPU_MODEL = 1;
        public const int UC_CPU_ARM_CORTEX_A15 = 84;

        public const int UC_PROT_NONE = 0;
        public const int UC_PROT_READ = 1;
        public const int UC_PROT_WRITE = 2;
        public const int UC_PROT_EXEC = 4;
        public const int UC_PROT_ALL = 7;

        public const int UC_HOOK_CODE = 1 << 1;
        public const int UC_HOOK_BLOCK = 1 << 2;
        public const int UC_HOOK_MEM_INVALID = 1 << 5;
        public const int UC_HOOK_INTR = 1 << 12;

        public const int UC_ERR_OK = 0;

        // ARM register ids (unicorn2 uc_arm_reg)
        public const int UC_ARM_REG_R0 = 66;
        public const int UC_ARM_REG_R1 = 67;
        public const int UC_ARM_REG_R2 = 68;
        public const int UC_ARM_REG_R3 = 69;
        public const int UC_ARM_REG_R4 = 70;
        public const int UC_ARM_REG_R5 = 71;
        public const int UC_ARM_REG_R6 = 72;
        public const int UC_ARM_REG_R7 = 73;
        public const int UC_ARM_REG_R8 = 74;
        public const int UC_ARM_REG_R9 = 75;
        public const int UC_ARM_REG_R10 = 76;
        public const int UC_ARM_REG_R11 = 77;
        public const int UC_ARM_REG_R12 = 78;
        public const int UC_ARM_REG_R13 = 79;
        public const int UC_ARM_REG_R14 = 80;
        public const int UC_ARM_REG_R15 = 81;
        public const int UC_ARM_REG_SP = UC_ARM_REG_R13;
        public const int UC_ARM_REG_LR = UC_ARM_REG_R14;
        public const int UC_ARM_REG_PC = UC_ARM_REG_R15;
        public const int UC_ARM_REG_CPSR = 88;
        public const int UC_ARM_REG_S0 = 94; // S0..S31 = 94..125
        public const int UC_ARM_REG_D0 = 157; // D0..D31 = 157..188

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_open(int arch, int mode, out IntPtr uc);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_close(IntPtr uc);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_map(IntPtr uc, ulong address, ulong size, int perms);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_map_ptr(IntPtr uc, ulong address, ulong size, int perms, IntPtr mem);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_write(IntPtr uc, ulong address, byte[] bytes, ulong size);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_read(IntPtr uc, ulong address, byte[] bytes, ulong size);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_read(IntPtr uc, ulong address, IntPtr bytes, ulong size);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_emu_start(IntPtr uc, ulong begin, ulong until, ulong timeout, ulong count);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_emu_stop(IntPtr uc);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_reg_read(IntPtr uc, int regid, ref ulong value);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_reg_write(IntPtr uc, int regid, ref ulong value);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_ctl(IntPtr uc, int ctl, ref int model);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_hook_add(IntPtr uc, out IntPtr hook, int type,
            IntPtr callback, IntPtr user_data, ulong begin, ulong end);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_hook_del(IntPtr uc, IntPtr hook);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_unmap(IntPtr uc, ulong address, ulong size);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_mem_protect(IntPtr uc, ulong address, ulong size, int perms);

        [DllImport(UnicornLib, CallingConvention = CallingConvention.Cdecl)]
        public static extern int uc_query(IntPtr uc, int query, ref ulong result);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate void CodeHookDelegate(IntPtr uc, ulong address, uint size, IntPtr user_data);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate bool IntrHookDelegate(IntPtr uc, int intno, IntPtr user_data);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate bool MemHookDelegate(IntPtr uc, int type, ulong address, int size, long value, IntPtr user_data);
    }
}
