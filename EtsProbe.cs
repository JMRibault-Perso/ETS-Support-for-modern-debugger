using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using TYPEATTR = System.Runtime.InteropServices.ComTypes.TYPEATTR;
using FUNCDESC = System.Runtime.InteropServices.ComTypes.FUNCDESC;
using IMPLTYPEFLAGS = System.Runtime.InteropServices.ComTypes.IMPLTYPEFLAGS;

internal static class EtsProbe
{
    [ComImport, Guid("00000001-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IClassFactory
    {
        [PreserveSig]
        int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr instance);
        [PreserveSig]
        int LockServer([MarshalAs(UnmanagedType.Bool)] bool locked);
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetClassObject(ref Guid clsid, ref Guid iid, out IntPtr factory);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryEx(string name, IntPtr file, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr module);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);

    [DllImport("oleaut32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    private static extern void LoadTypeLibEx(string file, int registrationKind, out ITypeLib library);

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length != 2 || (args[0] != "types" && args[0] != "types-summary" && args[0] != "load" && args[0] != "activate"))
            {
                Console.Error.WriteLine("Usage: EtsProbe.exe types|types-summary|load|activate <absolute DLL path>");
                return 2;
            }
            if (IntPtr.Size != 4)
                throw new InvalidOperationException("This probe must run as a 32-bit process.");
            string path = Path.GetFullPath(args[1]);
            if (!Path.IsPathRooted(args[1]) || !File.Exists(path))
                throw new ArgumentException("Supply an existing absolute DLL path.");
            Console.WriteLine("Process: x86; mode: {0}; file: {1}", args[0], path);
            if (args[0] == "types" || args[0] == "types-summary")
                InspectTypes(path, args[0] == "types");
            else if (args[0] == "load")
                InspectLoad(path);
            else
                InspectActivation(path);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("{0}: {1} (0x{2:X8})", ex.GetType().Name, ex.Message, ex.HResult);
            return 1;
        }
    }

    private static void InspectActivation(string path)
    {
        IntPtr module = LoadLibraryEx(path, IntPtr.Zero, 0x100 | 0x800);
        if (module == IntPtr.Zero)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            IntPtr entry = GetProcAddress(module, "DllGetClassObject");
            if (entry == IntPtr.Zero)
                throw new EntryPointNotFoundException("DllGetClassObject");
            GetClassObject getFactory = (GetClassObject)Marshal.GetDelegateForFunctionPointer(entry, typeof(GetClassObject));
            Guid clsid = new Guid("E837B163-BB31-11D0-A05C-0000C0A200A8");
            Guid factoryId = typeof(IClassFactory).GUID;
            IntPtr factoryPointer;
            Marshal.ThrowExceptionForHR(getFactory(ref clsid, ref factoryId, out factoryPointer));
            Console.WriteLine("DSAddIn class factory obtained without registration.");
            IClassFactory factory = (IClassFactory)Marshal.GetObjectForIUnknown(factoryPointer);
            Marshal.Release(factoryPointer);
            try
            {
                Guid commandId = new Guid("C0002F81-AE2E-11CF-AD07-00A0C9034965");
                IntPtr command;
                Marshal.ThrowExceptionForHR(factory.CreateInstance(IntPtr.Zero, ref commandId, out command));
                try
                {
                    Console.WriteLine("IDSAddIn instance created. No method invoked.");
                    IntPtr table = Marshal.ReadIntPtr(command);
                    for (int slot = 0; slot < 5; slot++)
                        Console.WriteLine("  IDSAddIn slot {0}: RVA 0x{1:X}", slot,
                            Marshal.ReadIntPtr(table, slot * IntPtr.Size).ToInt64() - module.ToInt64());
                }
                finally { Marshal.Release(command); }
            }
            finally { Marshal.ReleaseComObject(factory); }
        }
        finally
        {
            if (!FreeLibrary(module))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private static void InspectLoad(string path)
    {
        // Restrict dependencies to this DLL's directory and Windows system DLLs.
        IntPtr module = LoadLibraryEx(path, IntPtr.Zero, 0x100 | 0x800);
        if (module == IntPtr.Zero)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            Console.WriteLine("LoadLibraryEx succeeded. No exported function will be called.");
            string[] names = {
                "DllGetClassObject", "DllRegisterServer", "dbg_init", "dbg_pread",
                "_ETSDebug_Initialize@0", "_ETSDebug_OpenPort@0",
                "_ETSWaitForDebugEvent@8", "CommsOpen"
            };
            foreach (string name in names)
                Console.WriteLine("{0}: {1}", name,
                    GetProcAddress(module, name) == IntPtr.Zero ? "absent" : "present");
        }
        finally
        {
            if (!FreeLibrary(module))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private static void InspectTypes(string path, bool resolveInterfaces)
    {
        ITypeLib library;
        LoadTypeLibEx(path, 2, out library); // REGKIND_NONE: do not register.
        try
        {
            Console.WriteLine("Type library: {0}", Marshal.GetTypeLibName(library));
            for (int i = 0; i < library.GetTypeInfoCount(); i++)
            {
                ITypeInfo info;
                library.GetTypeInfo(i, out info);
                try
                {
                    InspectType(info, resolveInterfaces);
                }
                finally { Marshal.ReleaseComObject(info); }
            }
        }
        finally { Marshal.ReleaseComObject(library); }
    }

    private static void InspectType(ITypeInfo info, bool resolveInterfaces)
    {
        IntPtr attributes;
        info.GetTypeAttr(out attributes);
        try
        {
            TYPEATTR attr = (TYPEATTR)Marshal.PtrToStructure(attributes, typeof(TYPEATTR));
            string name, description, helpFile;
            int helpContext;
            info.GetDocumentation(-1, out name, out description, out helpContext, out helpFile);
            Console.WriteLine("{0} {1} {{{2}}}", attr.typekind, name, attr.guid);
            for (int i = 0; i < attr.cFuncs; i++)
            {
                IntPtr pointer;
                info.GetFuncDesc(i, out pointer);
                try
                {
                    FUNCDESC function = (FUNCDESC)Marshal.PtrToStructure(pointer, typeof(FUNCDESC));
                    info.GetDocumentation(function.memid, out name, out description, out helpContext, out helpFile);
                    Console.WriteLine("  {0}: DISPID={1}, invoke={2}, parameters={3}, call={4}, vtable={5}, returnVT={6}",
                        name, function.memid, function.invkind, function.cParams, function.callconv,
                        function.oVft, function.elemdescFunc.tdesc.vt);
                }
                finally { info.ReleaseFuncDesc(pointer); }
            }
            for (int i = 0; resolveInterfaces && i < attr.cImplTypes; i++)
            {
                int reference;
                info.GetRefTypeOfImplType(i, out reference);
                ITypeInfo implemented;
                info.GetRefTypeInfo(reference, out implemented);
                try
                {
                    IMPLTYPEFLAGS flags;
                    info.GetImplTypeFlags(i, out flags);
                    implemented.GetDocumentation(-1, out name, out description, out helpContext, out helpFile);
                    Console.WriteLine("  implements {0}: {1}", name, flags);
                }
                finally { Marshal.ReleaseComObject(implemented); }
            }
        }
        finally { info.ReleaseTypeAttr(attributes); }
    }
}
