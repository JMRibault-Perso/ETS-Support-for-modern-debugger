#define WIN32_LEAN_AND_MEAN
#define _WIN32_DCOM
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0400
#endif
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <stddef.h>
#include <stdlib.h>
#include <shlwapi.h>
#include <initguid.h>
#include <ObjModel\addauto.h>
#include <ObjModel\addguid.h>
#include <ObjModel\appguid.h>
#define TNT
#include <dilintf.h>

typedef char CheckMsbSize[sizeof(MSB) == 0x174 ? 1 : -1];
typedef char CheckMsbIpOffset[offsetof(MSB, msb_eip) == 0x34 ? 1 : -1];
typedef char CheckMsbSpOffset[offsetof(MSB, msb_esp) == 0x24 ? 1 : -1];
#ifdef ETS_LOADER_AUDIT
static void __cdecl AuditBreak(short);
static void __cdecl AuditClear();
static short __cdecl AuditMessage(BYTE *, BYTE *, int);
#endif
#include "EtsSession.h"
#include "EtsTargetGuard.h"
#include "EtsDownload.h"

#ifdef ETS_LOADER_AUDIT
static bool InstallAuditTransport(HMODULE backend);
static int AuditLoader(HMODULE backend);
#endif

// ABI verified against the DLL's embedded ICommands type information.
struct IEtsCommands : IDispatch
{
    STDMETHOD(ETS_About)() PURE;
    STDMETHOD(ETS_TargetInformation)() PURE;
    STDMETHOD(ETS_ConfigurationSettings)() PURE;
    STDMETHOD(ETS_NewWorkspace)() PURE;
    STDMETHOD(ETS_PortInputOutput)() PURE;
    STDMETHOD(ETS_VisualSystemBuilder)() PURE;
};
static const IID commandsId = {0xe837b164,0xbb31,0x11d0,{0xa0,0x5c,0x00,0x00,0xc0,0xa2,0x00,0xa8}};
static bool dialogObserved = false;
static bool cancelPosted = false;
static bool inventoryFailed = false;

static bool VendorDllPath(const char *name, char *path, size_t capacity)
{
    const char *directory = getenv("ETS_VENDOR_DIRECTORY");
    if (!directory || !*directory) directory = "C:\\Tools\\ETS\\bin";
    size_t length = strlen(directory);
    size_t nameLength = strlen(name);
    bool separator = length && (directory[length - 1] == '\\' ||
                                directory[length - 1] == '/');
    if (length + (separator ? 0 : 1) + nameLength + 1 > capacity) return false;
    strcpy(path, directory);
    if (!separator) strcat(path, "\\");
    strcat(path, name);
    return true;
}

class RegistrySandbox
{
    HKEY root, user, machine;
    bool userOverridden, machineOverridden;
    char path[160];
public:
    RegistrySandbox() : root(NULL), user(NULL), machine(NULL),
        userOverridden(false), machineOverridden(false) { path[0] = 0; }

    LONG Open()
    {
        sprintf(path, "Software\\PPM-SharedRam-Investigation\\EtsConfigHost-%lu", GetCurrentProcessId());
        DWORD disposition = 0;
        LONG result = RegCreateKeyExA(HKEY_CURRENT_USER, path, 0, NULL,
            REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &root, &disposition);
        if (result != ERROR_SUCCESS) { path[0] = 0; return result; }
        if (disposition != REG_CREATED_NEW_KEY)
        {
            RegCloseKey(root);
            root = NULL;
            path[0] = 0;
            return ERROR_ALREADY_EXISTS;
        }
        result = RegCreateKeyExA(root, "HKCU", 0, NULL, REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS, NULL, &user, NULL);
        if (result == ERROR_SUCCESS)
            result = RegCreateKeyExA(root, "HKLM", 0, NULL, REG_OPTION_VOLATILE,
                KEY_ALL_ACCESS, NULL, &machine, NULL);
        if (result == ERROR_SUCCESS)
        {
            result = RegOverridePredefKey(HKEY_CURRENT_USER, user);
            userOverridden = result == ERROR_SUCCESS;
        }
        if (result == ERROR_SUCCESS)
        {
            result = RegOverridePredefKey(HKEY_LOCAL_MACHINE, machine);
            machineOverridden = result == ERROR_SUCCESS;
        }
        if (result == ERROR_SUCCESS)
            puts("HKCU/HKLM redirected to disposable process-local registry settings. Edits are discarded on exit.");
        return result;
    }

    bool Close()
    {
        LONG result;
        if (machineOverridden)
        {
            result = RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL);
            if (result != ERROR_SUCCESS)
            {
                fprintf(stderr, "Restoring HKLM failed: Win32 %ld\n", result);
                return false;
            }
            machineOverridden = false;
        }
        if (userOverridden)
        {
            result = RegOverridePredefKey(HKEY_CURRENT_USER, NULL);
            if (result != ERROR_SUCCESS)
            {
                fprintf(stderr, "Restoring HKCU failed: Win32 %ld\n", result);
                return false;
            }
            userOverridden = false;
        }
        if (machine) { RegCloseKey(machine); machine = NULL; }
        if (user) { RegCloseKey(user); user = NULL; }
        if (root) { RegCloseKey(root); root = NULL; }
        if (!path[0]) return true;
        result = SHDeleteKeyA(HKEY_CURRENT_USER, path);
        if (result != ERROR_SUCCESS)
        {
            fprintf(stderr, "Removing registry sandbox %s failed: Win32 %ld\n", path, result);
            return false;
        }
        path[0] = 0;
        return true;
    }

    LONG MonitorOptions(short type, short port, bool vendorBackend = false, bool vendorDownload = false)
    {
        const char *sections[] = {"Software\\PharLap\\ETS\\Common\\HostCom",
            "Software\\PharLap\\ETS\\Common\\EtsDebug"};
        const char *names[] = {"CommsType", "Port", "Baud", "FixBaud",
            "ParallelPort", "NoLoad", "Attach"};
        DWORD values[] = {static_cast<DWORD>(type), static_cast<DWORD>(port),
            0, 0, 0, vendorBackend ? (vendorDownload ? 0UL : 2UL) : 1UL,
            vendorBackend ? 0UL : 1UL};
        for (int i = 0; i < 7; ++i)
        {
            HKEY key = NULL;
            LONG result = RegCreateKeyExA(HKEY_CURRENT_USER, sections[i < 5 ? 0 : 1],
                0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &key, NULL);
            if (result != ERROR_SUCCESS) return result;
            result = RegSetValueExA(key, names[i], 0, REG_DWORD,
                reinterpret_cast<const BYTE *>(&values[i]), sizeof(DWORD));
            RegCloseKey(key);
            if (result != ERROR_SUCCESS) return result;
        }
        HKEY hostCom = NULL;
        LONG result = RegOpenKeyExA(HKEY_CURRENT_USER, sections[0], 0, KEY_QUERY_VALUE, &hostCom);
        if (result != ERROR_SUCCESS) return result;
        DWORD observed[5] = {0};
        for (int j = 0; j < 5; ++j)
        {
            DWORD kind = 0, size = sizeof(DWORD);
            result = RegQueryValueExA(hostCom, names[j], NULL, &kind,
                reinterpret_cast<BYTE *>(&observed[j]), &size);
            if (result != ERROR_SUCCESS || kind != REG_DWORD || size != sizeof(DWORD) ||
                observed[j] != values[j])
            {
                if (result == ERROR_SUCCESS) result = ERROR_INVALID_DATA;
                break;
            }
        }
        RegCloseKey(hostCom);
        if (result != ERROR_SUCCESS) return result;
        printf("Isolated HostCom settings: type=%lu port=%lu baud=%lu fixBaud=%lu parallelPort=%lu.\n",
            observed[0], observed[1], observed[2], observed[3], observed[4]);
        return ERROR_SUCCESS;
    }
};

static HANDLE WINAPI OpenLegacyOptions(DWORD access, BOOL inherit, LPCSTR name)
{
    // This 1998 DLL requests zero access, then maps the object with FILE_MAP_WRITE.
    // Modern Windows rejects that open; narrow the translation to our owned block.
    if (access == 0 && name && !strcmp(name, "TDEMB Switch Vars"))
    {
        puts("Compatibility: opening owned option mapping with FILE_MAP_WRITE instead of zero access.");
        access = FILE_MAP_WRITE;
    }
    return OpenFileMappingA(access, inherit, name);
}

static bool InstallMappingCompatibility(HMODULE module)
{
    BYTE *base = reinterpret_cast<BYTE *>(module);
    IMAGE_DOS_HEADER *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
    IMAGE_NT_HEADERS *image = reinterpret_cast<IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
    DWORD importRva = image->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    IMAGE_IMPORT_DESCRIPTOR *descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(base + importRva);
    for (; descriptor->Name; ++descriptor)
    {
        if (_stricmp(reinterpret_cast<char *>(base + descriptor->Name), "KERNEL32.dll")) continue;
        if (!descriptor->OriginalFirstThunk) break;
        IMAGE_THUNK_DATA *names = reinterpret_cast<IMAGE_THUNK_DATA *>(base + descriptor->OriginalFirstThunk);
        IMAGE_THUNK_DATA *slots = reinterpret_cast<IMAGE_THUNK_DATA *>(base + descriptor->FirstThunk);
        for (; names->u1.AddressOfData; ++names, ++slots)
        {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
            IMAGE_IMPORT_BY_NAME *import = reinterpret_cast<IMAGE_IMPORT_BY_NAME *>(
                base + reinterpret_cast<DWORD>(names->u1.AddressOfData));
            if (strcmp(reinterpret_cast<char *>(import->Name), "OpenFileMappingA")) continue;
            if (reinterpret_cast<DWORD>(slots->u1.Function) != reinterpret_cast<DWORD>(GetProcAddress(
                GetModuleHandleA("KERNEL32.dll"), "OpenFileMappingA")))
            {
                fputs("Unexpected OpenFileMappingA import; refusing compatibility replacement.\n", stderr);
                return false;
            }
            DWORD protection;
            if (!VirtualProtect(&slots->u1.Function, sizeof(DWORD), PAGE_READWRITE, &protection))
            {
                fprintf(stderr, "Import protection failed: Win32 %lu\n", GetLastError());
                return false;
            }
            slots->u1.Function = reinterpret_cast<PDWORD>(&OpenLegacyOptions);
            DWORD ignored;
            if (!VirtualProtect(&slots->u1.Function, sizeof(DWORD), protection, &ignored))
            {
                fprintf(stderr, "Restoring import protection failed: Win32 %lu\n", GetLastError());
                return false;
            }
            return true;
        }
    }
    fputs("Expected legacy mapping import not found.\n", stderr);
    return false;
}

struct EtsVendorProcess
{
    HMODULE backend;
    explicit EtsVendorProcess(HMODULE module) : backend(module) {}

    bool Create(const char *image)
    {
        typedef int (__cdecl *Load)(const char *, const char *, const char *);
        Load load = reinterpret_cast<Load>(GetProcAddress(backend, "dbg_load"));
        if (!load) return fprintf(stderr, "Vendor dbg_load export missing.\n"), false;
        char environment[2] = {0, 0};
        int status = load(image, environment, "");
        printf("Vendor dbg_load returned %d.\n", status);
        if (status < 0)
        {
            fprintf(stderr, "Vendor dbg_load failed.\n");
            return false;
        }
        return true;
    }
};

static int MonitorQuery(bool readState, bool session, short port, short type, bool probeOnly,
                        EtsDownload *download = NULL, bool inspectDownload = false, bool probeDownload = false,
                        bool probeLoaderBlocks = false, const char *vendorImage = NULL,
                        bool vendorDownload = false)
{
#ifdef ETS_OFFLINE_TARGET_TEST
    // Test builds exercise main's preflight but cannot initialize any transport.
    if (!probeOnly)
    {
        fputs("OFFLINE TEST: target backend entry blocked.\n", stderr);
        return 90;
    }
#endif
    if (type == 1)
        fprintf(stderr, "LPT%d requires a compatible vendor I/O driver; installed etsio.sys is x86 on this 64-bit OS, and a working driver is not established. LPT transport is unverified.\n",
            port);
    char registryPath[MAX_PATH];
    if (!VendorDllPath("etsreg.dll", registryPath, sizeof(registryPath)))
    {
        fputs("Vendor directory path is too long.\n", stderr);
        return false;
    }
    HMODULE registryLibrary = LoadLibraryExA(registryPath, NULL, 0x100 | 0x800);
    if (!registryLibrary)
    {
        fprintf(stderr, "ETS option provider load failed: Win32 %lu\n", GetLastError());
        return 1;
    }
    // Layout recovered from rdilib32 dbg_init's shared-option reader.
    // The remaining fields are zero: no download and no optional logging.
    struct MonitorSwitches
    {
        BYTE reserved[0x14];
        short port;
        short padding;
        DWORD baudDivisor, fixedBaud, noLoad, debugFlags;
        DWORD reserved28, waitMode, parallelPort, reserved34, hardwareBreakpoints;
        DWORD logging[6];
        BYTE tail[0xa0 - 0x54];
    };
    typedef char CheckSwitchSize[sizeof(MonitorSwitches) == 0xa0 ? 1 : -1];
    typedef char CheckPortOffset[offsetof(MonitorSwitches, port) == 0x14 ? 1 : -1];
    typedef char CheckFlagOffset[offsetof(MonitorSwitches, debugFlags) == 0x24 ? 1 : -1];
    typedef char CheckHardwareOffset[offsetof(MonitorSwitches, hardwareBreakpoints) == 0x38 ? 1 : -1];
    typedef char CheckParallelPortOffset[offsetof(MonitorSwitches, parallelPort) == 0x30 ? 1 : -1];
    HANDLE mapping = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
        0, sizeof(MonitorSwitches), "TDEMB Switch Vars");
    if (!mapping)
    {
        fprintf(stderr, "Configuration mapping failed: Win32 %lu\n", GetLastError());
        FreeLibrary(registryLibrary);
        return 1;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS)
    {
        fputs("Another debugger configuration mapping exists; refusing to overwrite it.\n", stderr);
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
    MonitorSwitches *options = static_cast<MonitorSwitches *>(
        MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(MonitorSwitches)));
    if (!options)
    {
        fprintf(stderr, "Mapping configuration failed: Win32 %lu\n", GetLastError());
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
    ZeroMemory(options, sizeof(*options));
    options->port = port;
    // RDILIB converts a result below 9600 to the transport's auto-baud value 0.
    options->baudDivisor = type == 0 ? 13 : 12;
    options->noLoad = 1;
    if (download && !inspectDownload) options->noLoad = 0;
    if (vendorImage) options->noLoad = vendorDownload ? 0 : 2;
#ifdef ETS_LOADER_AUDIT
    if (!inspectDownload) options->noLoad = 0;
#endif
    options->debugFlags = 32;
    // rdilib selects LPT from this mapping field; HostCom ParallelPort remains 0 for auto lookup.
    options->parallelPort = type == 1 ? static_cast<DWORD>(port) : 0;
    options->hardwareBreakpoints = 1;
    printf("TDEMB options: port=%d baudDivisor=%lu fixedBaud=%lu parallelPort=%lu.\n",
        options->port, options->baudDivisor, options->fixedBaud, options->parallelPort);
    UnmapViewOfFile(options);
    char backendPath[MAX_PATH];
    if (!VendorDllPath(vendorImage ? "etsdebug.dll" : "rdilib32.dll",
                       backendPath, sizeof(backendPath)))
    {
        fputs("Vendor directory path is too long.\n", stderr);
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
    HMODULE backend = LoadLibraryExA(backendPath, NULL, 0x100 | 0x800);
    if (!backend)
    {
        fprintf(stderr, "Remote backend load failed: Win32 %lu\n", GetLastError());
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
    // cdecl signatures and init flag verified from the vendor backend's call sites.
    typedef int (__cdecl *Init)(int);
    typedef int (__cdecl *Query)();
    typedef int (__cdecl *ReadState)(MSB *);
    Init initialize = reinterpret_cast<Init>(GetProcAddress(backend, "dbg_init"));
    Query cpu = reinterpret_cast<Query>(GetProcAddress(backend, "rdilib_getTargetCPUType"));
    Query close = reinterpret_cast<Query>(GetProcAddress(backend, "dbg_close"));
    ReadState registers = reinterpret_cast<ReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    struct HostOptions { short type, diagnostics, port, padding; DWORD baud, fixedBaud; };
    typedef void (__cdecl *CommsInit)(HostOptions *);
    HMODULE transport = GetModuleHandleA("hstcom32.dll");
    CommsInit commsInit = transport ? reinterpret_cast<CommsInit>(GetProcAddress(transport, "CommsInit")) : NULL;
    if (!initialize || !cpu || !close || !commsInit || (readState && !registers))
    {
        fputs("Required remote backend export missing.\n", stderr);
        FreeLibrary(backend);
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
    if (!InstallMappingCompatibility(backend))
    {
        FreeLibrary(backend);
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
#ifdef ETS_LOADER_AUDIT
    if (!InstallAuditTransport(backend))
    {
        FreeLibrary(backend);
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
#endif
    HostOptions hostOptions = {0};
    commsInit(&hostOptions);
    printf("Vendor transport settings: type=%d port=%d baud=%lu fixed=%lu.\n",
        hostOptions.type, hostOptions.port, hostOptions.baud, hostOptions.fixedBaud);
    if (hostOptions.type != type || hostOptions.port != port ||
        hostOptions.baud != 0 || hostOptions.fixedBaud != 0)
    {
        fprintf(stderr, "Transport settings did not match requested type=%d port=%d with automatic baud; refusing connection.\n",
            type, port);
        FreeLibrary(backend);
        CloseHandle(mapping);
        FreeLibrary(registryLibrary);
        return 1;
    }
    if (probeOnly)
    {
        puts("Configuration probe complete; no monitor initialization or connection.");
        int result = FreeLibrary(backend) ? 0 : 1;
        if (result) fprintf(stderr, "Remote backend unload failed: Win32 %lu\n", GetLastError());
        CloseHandle(mapping);
        if (!FreeLibrary(registryLibrary))
        {
            fprintf(stderr, "ETS option provider unload failed: Win32 %lu\n", GetLastError());
            result = 1;
        }
        return result;
    }
#ifdef ETS_LOADER_AUDIT
    puts("OFFLINE loader audit: all backend transport imports replaced; no hardware connection.");
#else
    if (probeDownload)
        puts("Explicit bounded RAM probe; journaled writes/restoration only. No load, reset or execution.");
    else if (inspectDownload)
        puts("Read-only failed-download diagnosis; no load, execution or recovery.");
    else if (vendorImage)
        printf("Vendor %s requested on COM%d.\n", vendorDownload ? "download" : "no-download launch", port);
    else if (download)
        printf("Explicit download requested on COM%d; resetting application and verifying transfer.\n", port);
    else if (type == 1)
        printf("Attempting LPT%d session with compatible vendor I/O driver; transport remains unverified. No download or reset.\n",
            port);
    else
        printf("Connecting on COM%d with automatic baud; no download or reset.\n", port);
#endif
    int status = initialize(32);
    printf("dbg_init(32) returned %d.\n", status);
    int result = 1;
    if (status >= 0)
    {
        int target = cpu();
        printf("Target CPU query returned %d (0x%X).\n", target, target);
        result = target > 0 ? 0 : 1;
        if (result != 0)
            fputs("Target CPU identification failed.\n", stderr);
#ifdef ETS_LOADER_AUDIT
        else result = download ?
            ((probeDownload ? download->Probe(backend, probeLoaderBlocks) :
                inspectDownload ? download->Inspect(backend) : download->Run(backend)) ? 0 : 1) : AuditLoader(backend);
        if (result == 0 && download && session) result = SessionCommands(backend);
#else
        else if (vendorImage)
        {
            EtsVendorProcess vendorProcess(backend);
            result = vendorProcess.Create(vendorImage) ? 0 : 1;
            if (result == 0 && session) result = SessionCommands(backend);
        }
        else if (download)
        {
            result = (probeDownload ? download->Probe(backend, probeLoaderBlocks) :
                inspectDownload ? download->Inspect(backend) : download->Run(backend)) ? 0 : 1;
            if (result) puts("BRIDGE ERROR download-unconfirmed-preserve-recovery-record");
        }
        else if (readState)
        {
            // The vendor routine copies its response without a capacity argument.
            // Reserve the entire 1 KiB receive-buffer size, not only sizeof(MSB).
            union { MSB state; BYTE response[1024]; } snapshot;
            ZeroMemory(&snapshot, sizeof(snapshot));
            int stateResult = SelectEventThread(backend) ? registers(&snapshot.state) : -1;
            printf("dbg_rdmsb returned %d.\n", stateResult);
            if (stateResult != 0)
            {
                fputs("Saved machine-state read failed; no registers interpreted.\n", stderr);
                result = 1;
            }
            else
            {
                const MSB &state = snapshot.state;
                puts("Monitor-saved context (not yet verified as the loaded RT application):");
                printf("Event=%u value=0x%08lX protectedMode=%u\n",
                    state.msb_event, state.msb_evalue, state.msb_protmf);
                printf("CS:EIP=%04X:%08lX SS:ESP=%04X:%08lX EBP=%08lX EFLAGS=%08lX\n",
                    state.msb_cs, state.msb_eip, state.msb_ss, state.msb_esp,
                    state.msb_ebp, state.msb_eflags);
                printf("EAX=%08lX EBX=%08lX ECX=%08lX EDX=%08lX ESI=%08lX EDI=%08lX\n",
                    state.msb_eax, state.msb_ebx, state.msb_ecx, state.msb_edx,
                    state.msb_esi, state.msb_edi);
                printf("DS=%04X ES=%04X FS=%04X GS=%04X\n",
                    state.msb_ds, state.msb_es, state.msb_fs, state.msb_gs);
            }
        }
        if (result == 0 && session && !vendorImage) result = SessionCommands(backend);
#endif
    }
    int closed = close();
    printf("dbg_close returned %d.\n", closed);
    if (closed < 0) result = 1;
    if (!FreeLibrary(backend))
    {
        fprintf(stderr, "Remote backend unload failed: Win32 %lu\n", GetLastError());
        result = 1;
    }
    CloseHandle(mapping);
    FreeLibrary(registryLibrary);
    return result;
}

static BOOL CALLBACK PrintControl(HWND window, LPARAM)
{
    char text[1024] = {0}, kind[128] = {0};
    GetWindowTextA(window, text, sizeof(text));
    GetClassNameA(window, kind, sizeof(kind));
    printf("  control %d [%s]: %s\n", GetDlgCtrlID(window), kind, text);
    if (!strcmp(kind, "ComboBox"))
    {
        LRESULT count = SendMessageA(window, CB_GETCOUNT, 0, 0);
        if (count == CB_ERR)
        {
            fprintf(stderr, "Unable to enumerate combo control %d.\n", GetDlgCtrlID(window));
            inventoryFailed = true;
            return TRUE;
        }
        for (LRESULT i = 0; i < count; ++i)
        {
            LRESULT length = SendMessageA(window, CB_GETLBTEXTLEN, i, 0);
            if (length == CB_ERR || length >= sizeof(text))
            {
                fprintf(stderr, "Invalid combo item in control %d at %ld.\n",
                    GetDlgCtrlID(window), i);
                inventoryFailed = true;
                continue;
            }
            if (SendMessageA(window, CB_GETLBTEXT, i, reinterpret_cast<LPARAM>(text)) == CB_ERR)
            {
                fprintf(stderr, "Unable to read combo item in control %d at %ld.\n",
                    GetDlgCtrlID(window), i);
                inventoryFailed = true;
            }
            else
                printf("    option %ld: %s\n", i, text);
        }
    }
    else if (!strcmp(kind, "Button"))
    {
        LONG style = GetWindowLongA(window, GWL_STYLE) & 0x0f; // VC6 headers lack BS_TYPEMASK.
        if (style == BS_CHECKBOX || style == BS_AUTOCHECKBOX ||
            style == BS_RADIOBUTTON || style == BS_AUTORADIOBUTTON)
            printf("    checked: %ld\n", SendMessageA(window, BM_GETCHECK, 0, 0));
    }
    return TRUE;
}

static BOOL CALLBACK InspectWindow(HWND window, LPARAM)
{
    DWORD process = 0;
    GetWindowThreadProcessId(window, &process);
    if (process != GetCurrentProcessId() || !IsWindowVisible(window)) return TRUE;
    char title[256] = {0}, kind[128] = {0};
    GetWindowTextA(window, title, sizeof(title));
    GetClassNameA(window, kind, sizeof(kind));
    if (strcmp(kind, "#32770")) return TRUE;
    if (!dialogObserved)
    {
        printf("Observed dialog: %s\n", title);
        EnumChildWindows(window, PrintControl, 0);
        dialogObserved = true;
    }
    if ((!strcmp(title, "Target Configuration Settings") || !strcmp(title, "ETS VC5 Switch Settings")) &&
        GetDlgItem(window, IDCANCEL) && !cancelPosted)
    {
        cancelPosted = PostMessage(window, WM_COMMAND, IDCANCEL, 0) != FALSE;
        if (!cancelPosted)
            fprintf(stderr, "Posting Cancel failed: Win32 %lu\n", GetLastError());
        else
            puts("Posted Cancel to the original configuration dialog.");
    }
    return TRUE;
}

static VOID CALLBACK InspectTimer(HWND, UINT, UINT, DWORD)
{
    EnumWindows(InspectWindow, 0);
}

static HRESULT Unsupported(const char *method)
{
    fprintf(stderr, "Unsupported host service: %s (E_NOTIMPL)\n", method);
    return E_NOTIMPL;
}

#define UNSUPPORTED(name, args) STDMETHOD(name) args { return Unsupported(#name); }

class ConfigHost : public IApplication
{
    LONG references;
    IDispatch *commands;
public:
    ConfigHost() : references(1), commands(NULL) {}
    ~ConfigHost() { if (commands) commands->Release(); }

    STDMETHOD(QueryInterface)(REFIID iid, void **result)
    {
        if (!result) return E_POINTER;
        *result = NULL;
        if (iid == IID_IUnknown || iid == IID_IDispatch || iid == IID_IApplication)
        {
            *result = static_cast<IApplication *>(this);
            AddRef();
            return S_OK;
        }
        OLECHAR text[40];
        StringFromGUID2(iid, text, 40);
        fwprintf(stderr, L"Unsupported host interface: %s (E_NOINTERFACE)\n", text);
        return E_NOINTERFACE;
    }
    STDMETHOD_(ULONG, AddRef)() { return InterlockedIncrement(&references); }
    STDMETHOD_(ULONG, Release)()
    {
        LONG remaining = InterlockedDecrement(&references);
        if (!remaining) delete this;
        return remaining;
    }
    STDMETHOD(GetTypeInfoCount)(UINT *count)
    {
        if (!count) return E_POINTER;
        *count = 0;
        return S_OK;
    }
    UNSUPPORTED(GetTypeInfo, (UINT, LCID, ITypeInfo **))
    UNSUPPORTED(GetIDsOfNames, (REFIID, OLECHAR **, UINT, LCID, DISPID *))
    UNSUPPORTED(Invoke, (DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *))
    UNSUPPORTED(get_Height, (long *))
    UNSUPPORTED(put_Height, (long))
    UNSUPPORTED(get_Width, (long *))
    UNSUPPORTED(put_Width, (long))
    UNSUPPORTED(get_Top, (long *))
    UNSUPPORTED(put_Top, (long))
    UNSUPPORTED(get_Left, (long *))
    UNSUPPORTED(put_Left, (long))
    UNSUPPORTED(get_Name, (BSTR *))
    UNSUPPORTED(get_TextEditor, (IDispatch **))
    UNSUPPORTED(get_Version, (BSTR *))
    UNSUPPORTED(get_Path, (BSTR *))
    UNSUPPORTED(get_CurrentDirectory, (BSTR *))
    UNSUPPORTED(put_CurrentDirectory, (BSTR))
    UNSUPPORTED(get_FullName, (BSTR *))
    UNSUPPORTED(get_Application, (IDispatch **))
    UNSUPPORTED(get_Parent, (IDispatch **))
    UNSUPPORTED(get_ActiveDocument, (IDispatch **))
    UNSUPPORTED(get_Windows, (IDispatch **))
    UNSUPPORTED(get_Documents, (IDispatch **))
    UNSUPPORTED(get_ActiveWindow, (IDispatch **))
    UNSUPPORTED(get_WindowState, (DsWindowState *))
    UNSUPPORTED(put_WindowState, (DsWindowState))
    STDMETHOD(get_Debugger)(IDispatch **debugger)
    {
        if (!debugger) return E_POINTER;
        *debugger = NULL;
        return Unsupported("get_Debugger");
    }
    UNSUPPORTED(get_Projects, (IDispatch **))
    UNSUPPORTED(get_ActiveConfiguration, (IDispatch **))
    UNSUPPORTED(put_ActiveConfiguration, (IDispatch *))
    UNSUPPORTED(get_Visible, (VARIANT_BOOL *))
    UNSUPPORTED(put_Visible, (VARIANT_BOOL))
    UNSUPPORTED(get_ActiveProject, (IDispatch **))
    UNSUPPORTED(put_ActiveProject, (IDispatch *))
    UNSUPPORTED(put_Active, (VARIANT_BOOL))
    UNSUPPORTED(get_Active, (VARIANT_BOOL *))
    UNSUPPORTED(GetPackageExtension, (BSTR, IDispatch **))
    UNSUPPORTED(Quit, ())
    UNSUPPORTED(PrintToOutputWindow, (BSTR))
    UNSUPPORTED(ExecuteCommand, (BSTR))
    UNSUPPORTED(AddCommandBarButton, (long, BSTR, long))
    UNSUPPORTED(AddKeyBinding, (BSTR, BSTR, BSTR))
    UNSUPPORTED(Build, (VARIANT))
    UNSUPPORTED(RebuildAll, (VARIANT))
    UNSUPPORTED(ExecuteConfiguration, (VARIANT))
    STDMETHOD(SetAddInInfo)(long, IDispatch *dispatch, long, long, long)
    {
        if (!dispatch) return E_POINTER;
        if (commands) return E_UNEXPECTED;
        commands = dispatch;
        commands->AddRef();
        puts("Received add-in command object through SetAddInInfo.");
        return S_OK;
    }
    STDMETHOD(AddCommand)(BSTR name, BSTR method, long, long, VARIANT_BOOL *accepted)
    {
        if (!accepted) return E_POINTER;
        fwprintf(stdout, L"Registered local command: %s -> %s\n", name, method);
        *accepted = VARIANT_TRUE;
        return S_OK;
    }
    UNSUPPORTED(EnableModeless, (VARIANT_BOOL))
    UNSUPPORTED(Clean, (VARIANT))
    UNSUPPORTED(get_Errors, (long *))
    UNSUPPORTED(get_Warnings, (long *))
    UNSUPPORTED(AddProject, (BSTR, BSTR, BSTR, VARIANT_BOOL))

    HRESULT InspectCommand(bool invoke, bool automaticCancel)
    {
        if (!commands) return E_UNEXPECTED;
        IEtsCommands *typed = NULL;
        HRESULT result = commands->QueryInterface(commandsId, reinterpret_cast<void **>(&typed));
        if (FAILED(result)) return result;
        puts("Obtained typed ICommands without type-library registration.");
        if (invoke)
        {
            UINT timer = automaticCancel ? SetTimer(NULL, 0, 750, InspectTimer) : 0;
            if (automaticCancel && !timer)
            {
                result = HRESULT_FROM_WIN32(GetLastError());
                typed->Release();
                return result;
            }
            puts("Invoking original configuration dialog. Use Cancel to preserve settings.");
            result = typed->ETS_ConfigurationSettings();
            if (timer) KillTimer(NULL, timer);
            printf("Configuration method returned: 0x%08lX.\n", result);
            if (automaticCancel && SUCCEEDED(result) && (!dialogObserved || !cancelPosted || inventoryFailed))
            {
                fputs("Configuration dialog auto-cancel verification failed.\n", stderr);
                result = E_FAIL;
            }
        }
        typed->Release();
        return result;
    }
};

typedef HRESULT (STDAPICALLTYPE *GetClassObject)(REFCLSID, REFIID, void **);

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    short port = 4;
    short type = 0;
    bool session = false, probeOnly = false, downloadMode = false, transportOnly = false;
    bool vendorMode = argc == 4 && strlen(argv[1]) == strlen("vendor-com1") &&
        !strncmp(argv[1], "vendor-com", strlen("vendor-com")) &&
        argv[1][10] >= '1' && argv[1][10] <= '4' &&
        (!strcmp(argv[3], "VENDOR-DOWNLOAD") || !strcmp(argv[3], "VENDOR-NO-DOWNLOAD"));
    bool vendorDownload = vendorMode && !strcmp(argv[3], "VENDOR-DOWNLOAD");
    if (vendorMode)
    {
        DWORD attributes = GetFileAttributesA(argv[2]);
        if (PathIsRelativeA(argv[2]) || attributes == 0xffffffffUL ||
            (attributes & FILE_ATTRIBUTE_DIRECTORY))
        {
            fputs("Vendor launch requires an existing absolute image path.\n", stderr);
            return 2;
        }
        session = true;
        port = static_cast<short>(argv[1][10] - '0');
    }
    bool probeLoaderBlocks = argc == 5 && !strcmp(argv[1], "probe-loader-blocks-com4") &&
        !strcmp(argv[4], "TEST-AND-RESTORE-NO-EXECUTION");
    bool probeDownload = argc == 5 && (!strcmp(argv[1], "probe-download-com4") || probeLoaderBlocks) &&
        !strcmp(argv[4], "TEST-AND-RESTORE-NO-EXECUTION");
    bool inspectDownload = (argc == 4 || argc == 5) && !strcmp(argv[1], "diagnose-download-com4");
    if (probeDownload) inspectDownload = true;
    DWORD inspectionAddress = 0;
    if (inspectDownload && !probeDownload && argc == 5)
    {
        char trailing;
        if (sscanf(argv[4], "%lx%c", &inspectionAddress, &trailing) != 1)
        {
            fputs("Diagnostic address must be hexadecimal.\n", stderr);
            return 2;
        }
    }
    if (argc == 5 && strlen(argv[1]) == strlen("download-com1") &&
        !strncmp(argv[1], "download-com", strlen("download-com")) &&
        argv[1][12] >= '1' && argv[1][12] <= '4' &&
        (!strcmp(argv[4], "RESET-AND-DOWNLOAD") || !strcmp(argv[4], "RESET-AND-DOWNLOAD-TRANSPORT-ONLY")))
    {
        downloadMode = session = true;
        transportOnly = !strcmp(argv[4], "RESET-AND-DOWNLOAD-TRANSPORT-ONLY");
        port = static_cast<short>(argv[1][12] - '0');
    }
    if (argc == 2 && strlen(argv[1]) == strlen("session-com1") &&
        !strncmp(argv[1], "session-com", strlen("session-com")) &&
        argv[1][11] >= '1' && argv[1][11] <= '4')
    {
        session = true;
        port = static_cast<short>(argv[1][11] - '0');
    }
    if (argc == 2 && strlen(argv[1]) == strlen("session-lpt1") &&
        !strncmp(argv[1], "session-lpt", strlen("session-lpt")) &&
        argv[1][11] >= '1' && argv[1][11] <= '3')
    {
        session = true;
        type = 1;
        port = static_cast<short>(argv[1][11] - '0');
    }
    if (argc == 2 && strlen(argv[1]) == strlen("probe-com1") &&
        !strncmp(argv[1], "probe-com", strlen("probe-com")) &&
        argv[1][9] >= '1' && argv[1][9] <= '4')
    {
        probeOnly = true;
        port = static_cast<short>(argv[1][9] - '0');
    }
    if (argc == 2 && strlen(argv[1]) == strlen("probe-lpt1") &&
        !strncmp(argv[1], "probe-lpt", strlen("probe-lpt")) &&
        argv[1][9] >= '1' && argv[1][9] <= '3')
    {
        probeOnly = true;
        type = 1;
        port = static_cast<short>(argv[1][9] - '0');
    }
    if (!downloadMode && !inspectDownload && !vendorMode && (argc != 2 || (strcmp(argv[1], "inspect") && strcmp(argv[1], "config") &&
        strcmp(argv[1], "config-check") && strcmp(argv[1], "monitor-com4") &&
        strcmp(argv[1], "monitor-state-com4") && !session && !probeOnly)))
    {
        fputs("Usage: EtsConfigHost.exe inspect|config|config-check|monitor-com4|monitor-state-com4|session-com[1-4]|probe-com[1-4]|session-lpt[1-3]|probe-lpt[1-3]\n", stderr);
        fputs("Vendor launch: EtsConfigHost.exe vendor-com[1-4] absolute-image-path VENDOR-DOWNLOAD|VENDOR-NO-DOWNLOAD\n", stderr);
        fputs("Explicit reset/download: EtsConfigHost.exe download-com[1-4] absolute-image-path lowercase-sha256 RESET-AND-DOWNLOAD\n", stderr);
        fputs("Fast opt-in (bulk RAM unverified): use RESET-AND-DOWNLOAD-TRANSPORT-ONLY instead.\n", stderr);
        fputs("Read-only failed-download diagnosis: diagnose-download-com4 exact-recorded-snapshot-path lowercase-sha256\n", stderr);
        fputs("Bounded RAM probe: probe-download-com4 exact-recorded-snapshot-path lowercase-sha256 TEST-AND-RESTORE-NO-EXECUTION\n", stderr);
        fputs("400-byte loader-block probe: probe-loader-blocks-com4 exact-recorded-snapshot-path lowercase-sha256 TEST-AND-RESTORE-NO-EXECUTION\n", stderr);
        return 2;
    }
    EtsTargetGuard targetGuard;
    if (session || inspectDownload || !strcmp(argv[1], "monitor-com4") || !strcmp(argv[1], "monitor-state-com4"))
    {
        if (!targetGuard.Acquire() || !EtsPrepareTargetDirectory(inspectDownload,
            inspectDownload && !probeDownload, vendorMode)) return 1;
    }
    EtsDownload download(transportOnly);
    if ((downloadMode || inspectDownload) && !download.Prepare(argv[2], argv[3], inspectDownload, inspectionAddress))
    {
        fputs("Download preflight failed; inspect any retained EtsPendingDownload.bin before retrying.\n", stderr);
        return 1;
    }
    HRESULT result = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(result))
    {
        fprintf(stderr, "CoInitializeEx failed: 0x%08lX\n", result);
        return 1;
    }
    RegistrySandbox sandbox;
    LONG registryResult = sandbox.Open();
    if (registryResult != ERROR_SUCCESS)
    {
        fprintf(stderr, "Registry isolation failed: Win32 %ld\n", registryResult);
        sandbox.Close();
        CoUninitialize();
        return 1;
    }
    if (!strcmp(argv[1], "monitor-com4") || !strcmp(argv[1], "monitor-state-com4") ||
        session || probeOnly || inspectDownload)
    {
        registryResult = sandbox.MonitorOptions(type, port, vendorMode, vendorDownload);
        int queryResult = 1;
        if (registryResult == ERROR_SUCCESS)
        queryResult = MonitorQuery(!strcmp(argv[1], "monitor-state-com4"), session, port, type, probeOnly,
            downloadMode || inspectDownload ? &download : NULL, inspectDownload, probeDownload, probeLoaderBlocks,
            vendorMode ? argv[2] : NULL, vendorDownload);
        else
            fprintf(stderr, "Monitor settings failed: Win32 %ld\n", registryResult);
        CoUninitialize();
        if (!sandbox.Close()) return 1;
        return queryResult;
    }
    char vendorPath[MAX_PATH];
    if (!VendorDllPath("etsvc5.dll", vendorPath, sizeof(vendorPath)))
    {
        fputs("Vendor directory path is too long.\n", stderr);
        return 1;
    }
    HMODULE module = LoadLibraryExA(vendorPath, NULL, 0x100 | 0x800);
    if (!module)
    {
        fprintf(stderr, "LoadLibraryEx failed: Win32 %lu\n", GetLastError());
        sandbox.Close();
        CoUninitialize();
        return 1;
    }
    const CLSID clsid = {0xe837b163, 0xbb31, 0x11d0, {0xa0,0x5c,0x00,0x00,0xc0,0xa2,0x00,0xa8}};
    IClassFactory *factory = NULL;
    IDSAddIn *addin = NULL;
    ConfigHost *host = new ConfigHost;
    VARIANT_BOOL connected = VARIANT_FALSE;
    GetClassObject getFactory = reinterpret_cast<GetClassObject>(GetProcAddress(module, "DllGetClassObject"));
    result = getFactory ? getFactory(clsid, IID_IClassFactory, reinterpret_cast<void **>(&factory)) :
        HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    if (SUCCEEDED(result))
        result = factory->CreateInstance(NULL, IID_IDSAddIn, reinterpret_cast<void **>(&addin));
    if (SUCCEEDED(result))
    {
        result = addin->OnConnection(host, VARIANT_FALSE, 1, &connected);
        printf("OnConnection: 0x%08lX; connected=%d.\n", result, connected);
        if (SUCCEEDED(result) && connected == VARIANT_FALSE) result = E_FAIL;
        if (SUCCEEDED(result)) result = host->InspectCommand(strcmp(argv[1], "inspect") != 0,
            !strcmp(argv[1], "config-check"));
        if (connected != VARIANT_FALSE)
        {
            HRESULT cleanup = addin->OnDisconnection(VARIANT_FALSE);
            printf("OnDisconnection: 0x%08lX.\n", cleanup);
            if (SUCCEEDED(result)) result = cleanup;
        }
    }
    if (FAILED(result)) fprintf(stderr, "Host failed: 0x%08lX\n", result);
    if (addin) addin->Release();
    host->Release();
    if (factory) factory->Release();
    // Keep the module loaded through COM teardown, including cached type info.
    CoUninitialize();
    if (!FreeLibrary(module))
    {
        fprintf(stderr, "FreeLibrary failed: Win32 %lu\n", GetLastError());
        sandbox.Close();
        return 1;
    }
    if (!sandbox.Close()) return 1;
    return FAILED(result) ? 1 : 0;
}
