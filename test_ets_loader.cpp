#define ETS_LOADER_AUDIT
#define main EtsHostMain
#include "EtsConfigHost.cpp"
#undef main
#include "EtsLoaderVerification.h"

static BYTE memoryImage[0x8000000];
static MSB auditState;
static const char *auditImage;
static unsigned long commands[64], bytesWritten, unknownCommands;
static unsigned long failWrite, failRegisters, injectedFailures;
static bool omitWrite;
static bool useVerification;
static EtsLoaderVerification *verification;
static DWORD items[11];
static WORD shortReply;
static bool omitItem;
static bool corruptJump;
static bool omitRead;
static bool probeMode, probeAlias, probeLoaderBlocks, probeAliasSecondOnly;
static unsigned long failRead;

static WORD ReadWord(const BYTE *p) { WORD value; memcpy(&value, p, 2); return value; }
static DWORD ReadDword(const BYTE *p) { DWORD value; memcpy(&value, p, 4); return value; }
static void SetWord(BYTE *p, WORD value) { memcpy(p, &value, 2); }

static void __cdecl AuditBreak(short)
{
    fputs("FAIL: loader attempted a transport break.\n", stderr);
    ExitProcess(91);
}
static void __cdecl AuditClear() {}

static void __cdecl AuditInit(void *options)
{
    ZeroMemory(options, 16);
    short port = 4;
    memcpy(static_cast<BYTE *>(options) + 4, &port, 2);
}

static short __cdecl AuditOpen(void *options, void *)
{
    const BYTE *bytes = static_cast<const BYTE *>(options);
    DWORD baud, fixed;
    memcpy(&baud, bytes + 8, sizeof(baud));
    memcpy(&fixed, bytes + 12, sizeof(fixed));
    printf("OFFLINE CommsOpen baud=%lu fixed=%lu\n", baud, fixed);
    return baud == 0 && fixed == 0 ? 0 : -1;
}
static short __cdecl AuditClose(int) { return 0; }

static short __cdecl AuditRawMessage(BYTE *request, BYTE *reply, int)
{
    WORD length = ReadWord(request), command = ReadWord(request + 2);
    if (length < 4 || length > 1024 || command >= 64) return -1;
    ++commands[command];
    if (command == 17 && commands[17] == failRead) return -1;
    if (command == 17 && (omitRead ||
        (ReadDword(request + 4) == 0x101000 && auditState.msb_eip == 0x101000 &&
         getenv("ETS_AUDIT_OMIT_SECTION_READ"))))
    {
        SetWord(reply, static_cast<WORD>(4 + ReadDword(request + 10)));
        SetWord(reply + 2, 0);
        if (getenv("ETS_AUDIT_PARTIAL_SECTION_READ"))
            memcpy(reply + 4, memoryImage + ReadDword(request + 4), ReadDword(request + 10) - 1);
        return 0;
    }
    ZeroMemory(reply, 1024);
    SetWord(reply, 4);
    if (command == shortReply) return 0;
    switch (command)
    {
    case 43: SetWord(reply + 2, 1); return 0;
    case 44: SetWord(reply + 2, 5); return 0;
    case 42:
    {
        FILE *marker = fopen("EtsPendingDownload.bin", "r");
        if (marker)
        {
            char line[MAX_PATH];
            bool valid = fgets(line, sizeof(line), marker) && fgets(line, sizeof(line), marker) &&
                fgets(line, sizeof(line), marker);
            fclose(marker);
            if (!valid) return -1;
            line[strcspn(line, "\r\n")] = 0;
            HANDLE write = CreateFileA(line, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL, OPEN_EXISTING, 0, NULL);
            if (write != INVALID_HANDLE_VALUE) { CloseHandle(write); return -1; }
            if (GetLastError() != ERROR_SHARING_VIOLATION || DeleteFileA(line) ||
                GetLastError() != ERROR_SHARING_VIOLATION) return -1;
            puts("OFFLINE snapshot is pinned against modification and deletion.");
        }
        ZeroMemory(&auditState, sizeof(auditState));
        return 0;
    }
    case 15:
        if ((probeMode && getenv("ETS_PROBE_DRIFT_DEBUGREG") && commands[15] >= 10) ||
            (getenv("ETS_DIAG_DRIFT_DEBUGREG") && commands[15] >= 4))
            auditState.msb_dreg[7] |= 1;
        SetWord(reply, static_cast<WORD>(4 + sizeof(auditState)));
        memcpy(reply + 4, &auditState, sizeof(auditState));
        return 0;
    case 16:
        if (length != 4 + sizeof(auditState)) return -1;
        if (commands[16] == failRegisters)
        {
            ++injectedFailures;
            SetWord(reply + 2, 1);
            return 0;
        }
        memcpy(&auditState, request + 4, sizeof(auditState));
        return 0;
    case 17:
    case 18:
    {
        if (length < 14) return -1;
        DWORD address = ReadDword(request + 4), count = ReadDword(request + 10);
        WORD selector = ReadWord(request + 8);
        if ((selector != 0x18 && selector != 0x20 && selector != 0x28) ||
            count > 400 || address > sizeof(memoryImage) - count) return -1;
        if (command == 18)
        {
            if (length != 14 + count) return -1;
            if (probeMode)
            {
                if (probeLoaderBlocks)
                {
                    const DWORD blocks[2] = {0x2fff10, 0x37ff80};
                    bool approved = false;
                    for (DWORD block = 0; block < 2; ++block)
                        approved = approved || (address >= blocks[block] && address - blocks[block] < 400 &&
                            count <= 400 - (address - blocks[block]) &&
                            ((selector == 0x18 && address == blocks[block] && count == 400) ||
                             (selector == 0x20 && count <= 64)));
                    if (!approved || commands[18] > 16) return -1;
                }
                else if (count != 64 || selector != 0x20 || commands[18] > 4 ||
                    (address != 0x300000 && address != 0x380000)) return -1;
                FILE *journal = fopen("EtsPendingDownloadProbe.bin", "rb");
                DWORD header[2];
                bool saved = journal && fread(header, sizeof(header), 1, journal) == 1 &&
                    header[0] == 0x45544450 && header[1] == 2;
                if (journal) fclose(journal);
                if (!saved) return -1;
            }
            if (commands[18] == failWrite)
            {
                ++injectedFailures;
                if (!omitWrite) SetWord(reply + 2, 1);
                return 0;
            }
            if (getenv("ETS_AUDIT_WINDOWS"))
            {
                if (count < 400 || address < 0x100000 || address >= 0x400000)
                {
                    printf("OFFLINE auxiliary write address=%08lX selector=%04X count=%lu payload=", address, selector, count);
                    for (DWORD a = 0; a < count && a < 32; ++a) printf("%02X", request[14 + a]);
                    puts("");
                }
                const DWORD sites[2] = {0x300000, 0x380000};
                for (DWORD site = 0; site < 2; ++site)
                    if (count >= 64 && sites[site] >= address && sites[site] - address <= count - 64)
                    {
                        printf("OFFLINE window site=%08lX block=%08lX selector=%04X count=%lu payload=",
                            sites[site], address, selector, count);
                        for (DWORD byte = 0; byte < 64; ++byte)
                            printf("%02X", request[14 + sites[site] - address + byte]);
                        puts("");
                    }
            }
            memcpy(memoryImage + address, request + 14, count);
            if (probeMode && probeAlias && (!probeLoaderBlocks || selector == 0x18) &&
                (!probeAliasSecondOnly || commands[18] == 2))
            {
                DWORD site = address < 0x380000 - 400 ? 0x300000 : 0x380000;
                memcpy(memoryImage + (site == 0x300000 ? 0x380000 : 0x300000),
                    request + 14 + site - address, 32);
            }
            bytesWritten += count;
        }
        else
        {
            if (length != 14) return -1;
            SetWord(reply, static_cast<WORD>(4 + count));
            memcpy(reply + 4, memoryImage + address, count);
            if (getenv("ETS_DIAG_READ_SHAPE_MISMATCH") && address == 0x2fff10 && count == 400)
                memset(reply + 4 + 240, 0x7f, 32);
        }
        return 0;
    }
    case 59:
        if (length != 12 || ReadDword(request + 8) != 4 || ReadDword(request + 4) >= 11) return -1;
        SetWord(reply, 8);
        memcpy(reply + 4, &items[ReadDword(request + 4)], 4);
        return 0;
    case 60:
        if (length != 16 || ReadDword(request + 8) != 4 || ReadDword(request + 4) >= 11) return -1;
        if (getenv("ETS_AUDIT_WINDOWS"))
            printf("OFFLINE item write index=%lu value=%08lX\n", ReadDword(request + 4), ReadDword(request + 12));
        if (!omitItem) items[ReadDword(request + 4)] = ReadDword(request + 12);
        return 0;
    case 45:
    case 57:
        SetWord(reply, 8);
        reply[4] = 1;
        return 0;
    case 46:
        return 0;
    case 41:
        if (length != 28 || ReadDword(request + 4) != 1) return -1;
        auditState.msb_ebp = ReadDword(request + 8);
        auditState.msb_esp = ReadDword(request + 12);
        auditState.msb_cs = ReadWord(request + 16);
        auditState.msb_ss = ReadWord(request + 18);
        auditState.msb_eip = ReadDword(request + 20);
        auditState.msb_eflags = ReadDword(request + 24);
        return 0;
    case 35:
        if (length != 4 || !(auditState.msb_eflags & 0x100) ||
            auditState.msb_eip > sizeof(memoryImage) - 5) return -1;
        {
            const BYTE *code = memoryImage + auditState.msb_eip;
            if (code[0] == 0xeb) auditState.msb_eip += 2 + static_cast<signed char>(code[1]);
            else if (code[0] == 0xe9) auditState.msb_eip += 5 + ReadDword(code + 1);
            else return -1;
        }
        auditState.msb_event = 1;
        if (corruptJump) auditState.msb_fs ^= 8;
        SetWord(reply + 2, 1);
        return 0;
    case 23:
        if (length != 8 || ReadWord(request + 4) != 0x28 || ReadWord(request + 6) != 1) return -1;
        SetWord(reply, 12);
        {
            const BYTE descriptor[8] = {0x43, 0, 0x1c, 0x51, 8, 0x92, 0x40, 0};
            memcpy(reply + 4, descriptor, sizeof(descriptor));
            if (getenv("ETS_DIAG_BAD_LIMIT")) reply[4] = 0;
        }
        return 0;
    default:
        fprintf(stderr, "Unsupported offline command: %u length=%u\n", command, length);
        ++unknownCommands;
        return -1;
    }
}

static short __cdecl AuditMessage(BYTE *request, BYTE *reply, int wait)
{
    return verification ? verification->Message(request, reply, wait) :
        AuditRawMessage(request, reply, wait);
}

static bool InstallAuditTransport(HMODULE backend)
{
    BYTE *base = reinterpret_cast<BYTE *>(backend);
    IMAGE_DOS_HEADER *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
    IMAGE_NT_HEADERS *nt = reinterpret_cast<IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
    IMAGE_IMPORT_DESCRIPTOR *imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(
        base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    unsigned int patched = 0;
    for (; imports->Name; ++imports)
    {
        if (_stricmp(reinterpret_cast<char *>(base + imports->Name), "hstcom32.dll")) continue;
        if (!imports->OriginalFirstThunk) return false;
        IMAGE_THUNK_DATA *names = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imports->OriginalFirstThunk);
        IMAGE_THUNK_DATA *slots = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imports->FirstThunk);
        for (; names->u1.AddressOfData; ++names, ++slots)
        {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) return false;
            const char *name = reinterpret_cast<char *>(reinterpret_cast<IMAGE_IMPORT_BY_NAME *>(
                base + reinterpret_cast<DWORD>(names->u1.AddressOfData))->Name);
            FARPROC replacement = NULL;
            if (!strcmp(name, "CommsBreak")) replacement = reinterpret_cast<FARPROC>(AuditBreak);
            else if (!strcmp(name, "CommsInit")) replacement = reinterpret_cast<FARPROC>(AuditInit);
            else if (!strcmp(name, "CommsOpen")) replacement = reinterpret_cast<FARPROC>(AuditOpen);
            else if (!strcmp(name, "CommsClose")) replacement = reinterpret_cast<FARPROC>(AuditClose);
            else if (!strcmp(name, "messageControl")) replacement = reinterpret_cast<FARPROC>(AuditMessage);
            if (!replacement) return false;
            DWORD oldProtection, ignored;
            if (!VirtualProtect(&slots->u1.Function, sizeof(DWORD), PAGE_READWRITE, &oldProtection)) return false;
            slots->u1.Function = reinterpret_cast<PDWORD>(replacement);
            if (!VirtualProtect(&slots->u1.Function, sizeof(DWORD), oldProtection, &ignored)) return false;
            ++patched;
        }
    }
    return patched == 5;
}

static bool CompareLoadedSections()
{
    FILE *source = fopen(auditImage, "rb");
    if (!source) return false;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS nt;
    bool valid = fread(&dos, sizeof(dos), 1, source) == 1 && dos.e_magic == IMAGE_DOS_SIGNATURE &&
        dos.e_lfanew >= sizeof(dos) && !fseek(source, dos.e_lfanew, SEEK_SET) &&
        fread(&nt, sizeof(nt), 1, source) == 1 && nt.Signature == IMAGE_NT_SIGNATURE &&
        nt.FileHeader.SizeOfOptionalHeader == sizeof(IMAGE_OPTIONAL_HEADER);
    if (!valid) { fclose(source); return false; }
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i)
    {
        IMAGE_SECTION_HEADER section;
        if (fseek(source, dos.e_lfanew + sizeof(nt) + i * sizeof(section), SEEK_SET) ||
            fread(&section, sizeof(section), 1, source) != 1)
        { fclose(source); return false; }
        DWORD address = nt.OptionalHeader.ImageBase + section.VirtualAddress;
        if (!section.PointerToRawData || !section.SizeOfRawData) continue;
        if (address < nt.OptionalHeader.ImageBase || section.SizeOfRawData > sizeof(memoryImage) ||
            address > sizeof(memoryImage) - section.SizeOfRawData ||
            fseek(source, section.PointerToRawData, SEEK_SET))
        { fclose(source); return false; }
        DWORD different = 0;
        for (DWORD offset = 0; offset < section.SizeOfRawData; ++offset)
        {
            int byte = fgetc(source);
            if (byte == EOF) { fclose(source); return false; }
            if (memoryImage[address + offset] != static_cast<BYTE>(byte)) ++different;
        }
        printf("OFFLINE section %.8s bytes=%lu different=%lu\n",
            section.Name, section.SizeOfRawData, different);
        if (different && memcmp(section.Name, ".debug\0", 8))
        { fclose(source); return false; }
    }
    return fclose(source) == 0;
}

static int AuditLoader(HMODULE backend)
{
    typedef int (__cdecl *Load)(const char *, const char *, const char *);
    Load load = reinterpret_cast<Load>(GetProcAddress(backend, "dbg_load"));
    if (!load) return 1;
    char environment[2] = {0, 0};
    EtsLoaderVerification verifier(AuditRawMessage);
    if (useVerification) verification = &verifier;
    int status = load(auditImage, environment, "");
    verification = NULL;
    printf("OFFLINE loader result=%d writes=%lu bytes=%lu reset=%lu registerWrites=%lu go=%lu unknown=%lu\n",
        status, commands[18], bytesWritten, commands[42], commands[16], commands[35], unknownCommands);
    printf("OFFLINE read traffic: memory=%lu registers=%lu items=%lu\n",
        commands[17], commands[15], commands[59]);
    printf("OFFLINE loaded context: event=%u CS:EIP=%04X:%08lX SS:ESP=%04X:%08lX flags=%08lX\n",
        auditState.msb_event, auditState.msb_cs, auditState.msb_eip,
        auditState.msb_ss, auditState.msb_esp, auditState.msb_eflags);
    if (failWrite || failRegisters)
    {
        printf("OFFLINE injected=%lu ignored=%d\n", injectedFailures,
            injectedFailures != 0 && status >= 0);
        if (useVerification && !verifier.Failed()) return 1;
        return injectedFailures != 1 || commands[35] || unknownCommands ? 1 : 0;
    }
    if (useVerification)
        printf("OFFLINE verified bytes=%lu failed=%d\n", verifier.VerifiedBytes(), verifier.Failed());
    return status < 0 || verifier.Failed() || !commands[42] || !commands[18] || commands[35] || unknownCommands ||
        !CompareLoadedSections() ? 1 : 0;
}

static bool InitializeAuditContext(const char *path)
{
    FILE *source = fopen(path, "rb");
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS nt;
    bool valid = source && fread(&dos, sizeof(dos), 1, source) == 1 &&
        dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= sizeof(dos) &&
        !fseek(source, dos.e_lfanew, SEEK_SET) && fread(&nt, sizeof(nt), 1, source) == 1 &&
        nt.Signature == IMAGE_NT_SIGNATURE;
    if (source) fclose(source);
    if (!valid)
    {
        fputs("Invalid offline context image.\n", stderr);
        return false;
    }
    auditState.msb_protmf = 1;
    auditState.msb_cs = 0x18;
    auditState.msb_ss = 0x20;
    auditState.msb_fs = 0x28;
    auditState.msb_eip = nt.OptionalHeader.ImageBase + nt.OptionalHeader.AddressOfEntryPoint;
    auditState.msb_eflags = 0x202;
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 5 && (!strcmp(argv[1], "probe-download-com4") || !strcmp(argv[1], "probe-loader-blocks-com4")))
    {
        probeMode = true;
        probeLoaderBlocks = !strcmp(argv[1], "probe-loader-blocks-com4");
        probeAlias = getenv("ETS_PROBE_ALIAS") != NULL;
        probeAliasSecondOnly = getenv("ETS_PROBE_ALIAS_SECOND_ONLY") != NULL;
        if (probeAliasSecondOnly) probeAlias = true;
        if (getenv("ETS_PROBE_FAIL_RESTORE")) failWrite = 3;
        if (getenv("ETS_PROBE_FAIL_READ")) failRead = 10;
        if (getenv("ETS_PROBE_SHORT_READ")) shortReply = 17;
        if (!InitializeAuditContext(argv[2])) return 2;
        if (getenv("ETS_PROBE_CHANGED_CONTEXT")) auditState.msb_eip ^= 1;
        const DWORD blocks[2] = {probeLoaderBlocks ? 0x2fff10 : 0x300000,
                                probeLoaderBlocks ? 0x37ff80 : 0x380000};
        const DWORD count = probeLoaderBlocks ? 400 : 64;
        memset(memoryImage + blocks[0], 0x11, count);
        memset(memoryImage + blocks[1], 0x22, count);
        memset(memoryImage + 0x300000, 0xcc, 32);
        memset(memoryImage + 0x380000, 0xcc, 32);
        int result = EtsHostMain(argc, argv);
        printf("OFFLINE probe writes=%lu bytes=%lu reset=%lu registerWrites=%lu go=%lu\n",
            commands[18], bytesWritten, commands[42], commands[16] + commands[41], commands[35]);
        if (commands[42] || commands[16] || commands[41] || commands[35] || commands[60] ||
            unknownCommands || commands[18] > (probeLoaderBlocks ? 16UL : 4UL)) return 98;
        if (!failWrite && !failRead && !shortReply && !getenv("ETS_PROBE_DRIFT_DEBUGREG") &&
            !getenv("ETS_PROBE_CHANGED_CONTEXT"))
            for (DWORD block = 0; block < 2; ++block)
                for (DWORD i = 0; i < count; ++i)
                {
                    DWORD site = block == 0 ? 0x300000 : 0x380000;
                    BYTE expected = blocks[block] + i >= site && blocks[block] + i - site < 32 ?
                        0xcc : block == 0 ? 0x11 : 0x22;
                    if (memoryImage[blocks[block] + i] != expected) return 99;
                }
        return result;
    }
    if ((argc == 4 || argc == 5) && !strcmp(argv[1], "diagnose-download-com4"))
    {
        auditImage = argv[2];
        if (!InitializeAuditContext(auditImage)) return 2;
        if (getenv("ETS_DIAG_SHORT_ITEM")) shortReply = 59;
        int result = EtsHostMain(argc, argv);
        if (commands[42] || commands[18] || commands[16] || commands[41] || commands[35] || commands[60]) return 98;
        return result;
    }
    if (argc == 5 && !strcmp(argv[1], "download-com4"))
    {
        auditImage = argv[2];
        return EtsHostMain(argc, argv);
    }
    if (argc == 2 && !strcmp(argv[1], "--protocol-tests"))
    {
        BYTE request[1024] = {0}, reply[1024];
        const WORD badCommands[] = {35, 17, 15, 60, 18};
        for (int i = 0; i < sizeof(badCommands) / sizeof(badCommands[0]); ++i)
        {
            ZeroMemory(commands, sizeof(commands));
            ZeroMemory(request, sizeof(request));
            shortReply = i == 2 ? 15 : 0;
            omitItem = i == 3;
            omitRead = i == 4;
            WORD command = badCommands[i];
            SetWord(request, command == 60 ? 16 : command == 18 ? 15 : 4);
            SetWord(request + 2, command);
            if (command == 18)
            {
                DWORD address = 0x100000, count = 1;
                memcpy(request + 4, &address, 4);
                SetWord(request + 8, 0x20);
                memcpy(request + 10, &count, 4);
                request[14] = 0x55;
            }
            if (command == 60)
            {
                DWORD index = 2, count = 4, value = 1234;
                memcpy(request + 4, &index, 4);
                memcpy(request + 8, &count, 4);
                memcpy(request + 12, &value, 4);
            }
            EtsLoaderVerification verifier(AuditRawMessage);
            if (verifier.Message(request, reply, 0) >= 0 || !verifier.Failed()) return 1;
            unsigned long before = commands[42];
            SetWord(request, 4);
            SetWord(request + 2, 42);
            if (verifier.Message(request, reply, 0) >= 0 || commands[42] != before) return 1;
            if (i < 2 && commands[command]) return 1;
        }
        puts("PASS: unknown commands, malformed requests, short/omitted payloads, omitted items, and latched refusal.");
        return 0;
    }
    if ((argc != 2 && argc != 3 && argc != 4 && argc != 6) || strlen(argv[1]) >= MAX_PATH)
    {
        fputs("Usage: test_ets_loader.exe absolute-image-path [verified|[verified-]fail-write|[verified-]omit-write|[verified-]fail-register ordinal] (offline only)\n", stderr);
        return 2;
    }
    auditImage = argv[1];
    if (argc == 3)
    {
        if (strcmp(argv[2], "verified")) return 2;
        useVerification = true;
    }
    bool guarded = argc >= 4 && (!strcmp(argv[2], "guarded") || !strcmp(argv[2], "guarded-fast"));
    if (argc == 4 || argc == 6)
    {
        const char *fault = argc == 6 && guarded ? argv[4] : argv[2];
        if (argc == 6 && !guarded) return 2;
        if (!guarded || argc == 6)
        {
            if (!strncmp(fault, "verified-", 9)) { useVerification = true; fault += 9; }
            char trailing;
            unsigned long ordinal;
            if (sscanf(argv[argc - 1], "%lu%c", &ordinal, &trailing) != 1 || !ordinal) return 2;
            if (!strcmp(fault, "fail-register")) failRegisters = ordinal;
            else if (!strcmp(fault, "corrupt-jump") && ordinal == 1) corruptJump = true;
            else if (!strcmp(fault, "fail-write") || !strcmp(fault, "omit-write"))
            {
                failWrite = ordinal;
                omitWrite = !strcmp(fault, "omit-write");
            }
            else return 2;
        }
    }
    if (guarded)
    {
        char guardedMode[] = "download-com4";
        char confirmation[64];
        strcpy(confirmation, !strcmp(argv[2], "guarded-fast") ?
            "RESET-AND-DOWNLOAD-TRANSPORT-ONLY" : "RESET-AND-DOWNLOAD");
        char *guardedArgs[] = {argv[0], guardedMode, argv[1], argv[3], confirmation};
        int result = EtsHostMain(5, guardedArgs);
        printf("OFFLINE guarded traffic: memoryReads=%lu memoryWrites=%lu go=%lu\n",
            commands[17], commands[18], commands[35]);
        return result;
    }
    char mode[] = "monitor-com4";
    char *args[] = {argv[0], mode};
    return EtsHostMain(2, args);
}
