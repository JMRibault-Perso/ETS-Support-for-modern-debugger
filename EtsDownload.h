#ifndef ETS_DOWNLOAD_H
#define ETS_DOWNLOAD_H

#include <wincrypt.h>
#include <stdlib.h>
#include "EtsLoaderVerification.h"
#ifndef PROV_RSA_AES
#define PROV_RSA_AES 24
#endif
#ifndef CALG_SHA_256
#define CALG_SHA_256 (ALG_CLASS_HASH | ALG_TYPE_ANY | 12)
#endif

static EtsLoaderVerification *etsDownloadVerifier = NULL;

static short __cdecl EtsDownloadMessage(BYTE *request, BYTE *reply, int wait)
{
    return etsDownloadVerifier ? etsDownloadVerifier->Message(request, reply, wait) : -1;
}

class EtsDownload
{
    BYTE *data;
    DWORD size, entry, destination, inspectionAddress;
    char snapshot[MAX_PATH], digest[65];
    HANDLE pinned, directory;
    bool completed, markerCreated, transportOnly;

    EtsDownload(const EtsDownload &);
    EtsDownload &operator=(const EtsDownload &);

    static bool Fail(const char *stage)
    {
        fprintf(stderr, "Download failed: %s (Win32 %lu). No automatic retry.\n", stage, GetLastError());
        return false;
    }

    static EtsMessageControl TargetControl()
    {
#ifdef ETS_LOADER_AUDIT
        return AuditMessage;
#else
        HMODULE transport = GetModuleHandleA("hstcom32.dll");
        return transport ? reinterpret_cast<EtsMessageControl>(GetProcAddress(transport, "messageControl")) : NULL;
#endif
    }

    static bool ProbeRead(EtsLoaderVerification &verifier, DWORD address, WORD selector, BYTE *bytes, DWORD count)
    {
        BYTE request[14], first[1024], second[1024];
        WORD length = sizeof(request), command = 17;
        memcpy(request, &length, 2);
        memcpy(request + 2, &command, 2);
        memcpy(request + 4, &address, 4);
        memcpy(request + 8, &selector, 2);
        memcpy(request + 10, &count, 4);
        if (verifier.Message(request, first, 0) || verifier.Message(request, second, 0) ||
            memcmp(first + 4, second + 4, count)) return Fail("inconsistent probe read");
        memcpy(bytes, first + 4, count);
        return true;
    }

    static bool ProbeWrite(EtsLoaderVerification &verifier, DWORD address, const BYTE *bytes,
                           DWORD count, WORD selector)
    {
        BYTE request[414], reply[1024];
        WORD length = static_cast<WORD>(14 + count), command = 18;
        memcpy(request, &length, 2);
        memcpy(request + 2, &command, 2);
        memcpy(request + 4, &address, 4);
        memcpy(request + 8, &selector, 2);
        memcpy(request + 10, &count, 4);
        memcpy(request + 14, bytes, count);
        return verifier.Message(request, reply, 0) == 0 ? true : Fail("unconfirmed probe write");
    }

    static bool ProbeContext(HMODULE backend, EtsReadState read, const MSB &original, DWORD thread)
    {
        DWORD selected = 0;
        MSB current;
        return SelectEventThread(backend, &selected) && selected == thread &&
            !ReadStepSnapshot(read, current) && SameStepContext(original, current) &&
            !memcmp(original.msb_dreg, current.msb_dreg, sizeof(original.msb_dreg));
    }

    const BYTE *FileBytes(DWORD address, DWORD count) const
    {
        const IMAGE_DOS_HEADER *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(data);
        const IMAGE_NT_HEADERS *nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(data + dos->e_lfanew);
        const IMAGE_SECTION_HEADER *sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const IMAGE_SECTION_HEADER &s = sections[i];
            DWORD start = nt->OptionalHeader.ImageBase + s.VirtualAddress;
            if (s.PointerToRawData && address >= start && address - start <= s.SizeOfRawData &&
                count <= s.SizeOfRawData - (address - start))
                return data + s.PointerToRawData + (address - start);
        }
        return NULL;
    }

    bool Validate()
    {
        if (size < sizeof(IMAGE_DOS_HEADER)) return false;
        const IMAGE_DOS_HEADER *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(data);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < sizeof(*dos) ||
            static_cast<DWORD>(dos->e_lfanew) > size - sizeof(IMAGE_NT_HEADERS)) return false;
        const IMAGE_NT_HEADERS *nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(data + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
            nt->FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER) ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC ||
            (nt->OptionalHeader.Subsystem != 0x82 && nt->OptionalHeader.Subsystem != 3) ||
            !(nt->FileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) ||
            (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) ||
            nt->FileHeader.NumberOfSections < 1 || nt->FileHeader.NumberOfSections > 32 ||
            static_cast<DWORD>(dos->e_lfanew) + sizeof(*nt) +
                nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > size ||
            nt->OptionalHeader.ImageBase < 0x100000 || nt->OptionalHeader.ImageBase >= 0x8000000 ||
            !nt->OptionalHeader.SizeOfImage ||
            nt->OptionalHeader.SizeOfImage > 0x8000000 - nt->OptionalHeader.ImageBase ||
            nt->OptionalHeader.AddressOfEntryPoint >= nt->OptionalHeader.SizeOfImage) return false;
        const IMAGE_SECTION_HEADER *sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const IMAGE_SECTION_HEADER &s = sections[i];
            DWORD span = s.Misc.VirtualSize > s.SizeOfRawData ? s.Misc.VirtualSize : s.SizeOfRawData;
            if (!span || s.VirtualAddress >= nt->OptionalHeader.SizeOfImage ||
                span > nt->OptionalHeader.SizeOfImage - s.VirtualAddress ||
                (s.PointerToRawData && (s.PointerToRawData > size || s.SizeOfRawData > size - s.PointerToRawData)))
                return false;
            if (s.PointerToRawData && s.SizeOfRawData && memcmp(s.Name, ".debug\0", 8) &&
                (s.Characteristics & 0xffff) != 0x20 && (s.Characteristics & 0xffff) != 0x40)
                return false;
            for (WORD j = 0; j < i; ++j)
            {
                const IMAGE_SECTION_HEADER &other = sections[j];
                DWORD otherSpan = other.Misc.VirtualSize > other.SizeOfRawData ?
                    other.Misc.VirtualSize : other.SizeOfRawData;
                if (s.VirtualAddress < other.VirtualAddress + otherSpan &&
                    other.VirtualAddress < s.VirtualAddress + span) return false;
            }
        }
        entry = nt->OptionalHeader.ImageBase + nt->OptionalHeader.AddressOfEntryPoint;
        if (nt->OptionalHeader.Subsystem != 0x82)
        {
            const BYTE *signature = FileBytes(entry + 2, 4);
            if (!signature || memcmp(signature, "INT3", 4)) return false;
        }
        const BYTE *code = FileBytes(entry, 5);
        if (!code) return false;
        __int64 offset;
        if (code[0] == 0xeb) offset = 2 + static_cast<signed char>(code[1]);
        else if (code[0] == 0xe9) { long displacement; memcpy(&displacement, code + 1, 4); offset = 5 + static_cast<__int64>(displacement); }
        else return false;
        if (entry + offset < 0x100000 || entry + offset >= 0x8000000) return false;
        destination = static_cast<DWORD>(entry + offset);
        if (destination == entry || !FileBytes(destination, 1)) return false;
        bool entryExecutable = false, destinationExecutable = false;
        for (WORD k = 0; k < nt->FileHeader.NumberOfSections; ++k)
        {
            const IMAGE_SECTION_HEADER &s = sections[k];
            DWORD start = nt->OptionalHeader.ImageBase + s.VirtualAddress;
            if (!(s.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            if (entry >= start && entry - start < s.SizeOfRawData) entryExecutable = true;
            if (destination >= start && destination - start < s.SizeOfRawData) destinationExecutable = true;
        }
        return entryExecutable && destinationExecutable;
    }

    bool VerifySections(EtsLoaderVerification &verifier)
    {
        const IMAGE_DOS_HEADER *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(data);
        const IMAGE_NT_HEADERS *nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(data + dos->e_lfanew);
        const IMAGE_SECTION_HEADER *sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const IMAGE_SECTION_HEADER &s = sections[i];
            if (!s.PointerToRawData || !s.SizeOfRawData || !memcmp(s.Name, ".debug\0", 8)) continue;
            if ((s.Characteristics & 0xffff) != 0x20 && (s.Characteristics & 0xffff) != 0x40) return false;
            for (DWORD offset = 0; offset < s.SizeOfRawData;)
            {
                DWORD count = s.SizeOfRawData - offset;
                if (count > 400) count = 400;
                PTR386 pointer;
                pointer.offset = nt->OptionalHeader.ImageBase + s.VirtualAddress + offset;
                pointer.selector = (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) ? 0x18 : 0x20;
                BYTE request[14], reply[1024];
                WORD length = sizeof(request), command = 17;
                memcpy(request, &length, 2);
                memcpy(request + 2, &command, 2);
                memcpy(request + 4, &pointer.offset, 4);
                memcpy(request + 8, &pointer.selector, 2);
                memcpy(request + 10, &count, 4);
                const BYTE *expected = data + s.PointerToRawData + offset;
                if (verifier.Message(request, reply, 0, expected))
                {
                    fprintf(stderr, "Download section read failed at %08lX.\n", pointer.offset);
                    return false;
                }
                for (DWORD byte = 0; byte < count; ++byte)
                    if (reply[4 + byte] != expected[byte])
                    {
                        fprintf(stderr, "Download section %.8s mismatch at %08lX: expected %02X, read %02X.\n",
                            s.Name, pointer.offset + byte, expected[byte], reply[4 + byte]);
                        return false;
                    }
                offset += count;
                if (offset == s.SizeOfRawData || offset / 262144 != (offset - count) / 262144)
                {
                    printf("ETS DOWNLOAD checked %.8s: %lu/%lu bytes\n", s.Name, offset, s.SizeOfRawData);
                    fflush(stdout);
                }
            }
        }
        return true;
    }

public:
    explicit EtsDownload(bool fast = false) : data(NULL), size(0), entry(0), destination(0), inspectionAddress(0),
        pinned(INVALID_HANDLE_VALUE), directory(INVALID_HANDLE_VALUE), completed(false), markerCreated(false),
        transportOnly(fast)
    { snapshot[0] = digest[0] = 0; }
    ~EtsDownload()
    {
        if (pinned != INVALID_HANDLE_VALUE) CloseHandle(pinned);
        if (snapshot[0] && (completed || !markerCreated) && !DeleteFileA(snapshot))
            fprintf(stderr, "Download snapshot cleanup failed: Win32 %lu\n", GetLastError());
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        if (data) free(data);
    }

    bool Prepare(const char *path, const char *sha256, bool inspection = false, DWORD inspectAddress = 0)
    {
        if (PendingRecoveryRecord()) return Fail("pending breakpoint or interrupted-step record");
        if (!path || !sha256 || PathIsRelativeA(path) || strlen(path) >= MAX_PATH || strlen(sha256) != 64)
            return Fail("expected an absolute image path and lowercase SHA256");
        for (const char *p = sha256; *p; ++p)
            if (!strchr("0123456789abcdef", *p)) return false;
        if (inspection)
        {
            char actual[512], expected[512];
            FILE *marker = fopen("EtsPendingDownload.bin", "rb");
            if (!marker) return Fail("opening download record for read-only diagnosis");
            size_t length = fread(actual, 1, sizeof(actual), marker);
            bool closed = fclose(marker) == 0;
            int expectedLength = _snprintf(expected, sizeof(expected), "ETS-DOWNLOAD-1\n%s\n%s\n", sha256, path);
            if (!closed || expectedLength <= 0 || expectedLength >= sizeof(expected) ||
                length != static_cast<size_t>(expectedLength) || memcmp(actual, expected, length))
                return Fail("diagnosis requires the exact recorded snapshot path and SHA256");
        }
        HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (file == INVALID_HANDLE_VALUE) return Fail("opening image with deny-write sharing");
        DWORD high = 0, got = 0;
        size = GetFileSize(file, &high);
        data = size >= sizeof(IMAGE_NT_HEADERS) && size <= 64 * 1024 * 1024 && !high ?
            static_cast<BYTE *>(malloc(size)) : NULL;
        bool valid = data && ReadFile(file, data, size, &got, NULL) && got == size;
        if (!CloseHandle(file)) valid = false;
        HCRYPTPROV provider = 0;
        HCRYPTHASH hash = 0;
        BYTE bytes[32];
        DWORD length = sizeof(bytes);
        valid = valid && CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
            CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash) &&
            CryptHashData(hash, data, size, 0) && CryptGetHashParam(hash, HP_HASHVAL, bytes, &length, 0) &&
            length == sizeof(bytes);
        if (hash) CryptDestroyHash(hash);
        if (provider) CryptReleaseContext(provider, 0);
        if (!valid) return Fail("reading or hashing image");
        for (DWORD i = 0; i < sizeof(bytes); ++i) sprintf(digest + i * 2, "%02x", bytes[i]);
        if (strcmp(digest, sha256)) return Fail("image SHA256 mismatch");
        if (!Validate()) return Fail("unsupported image layout or entry instruction");
        if (inspection)
        {
            inspectionAddress = inspectAddress ? inspectAddress : entry;
            return FileBytes(inspectionAddress, 64) ? true : Fail("diagnostic window is not file-backed");
        }
        char cwd[MAX_PATH];
        DWORD cwdSize = GetCurrentDirectoryA(sizeof(cwd), cwd);
        if (!cwdSize || cwdSize >= sizeof(cwd) || cwdSize > 120) return Fail("snapshot directory path too long");
        directory = CreateFileA(cwd, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (directory == INVALID_HANDLE_VALUE || !GetTempFileNameA(cwd, "ets", 0, snapshot))
            return Fail("creating immutable image snapshot");
        pinned = CreateFileA(snapshot, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        DWORD written = 0;
        if (pinned == INVALID_HANDLE_VALUE || !WriteFile(pinned, data, size, &written, NULL) ||
            written != size || !FlushFileBuffers(pinned)) return Fail("writing immutable image snapshot");
        HANDLE marker = CreateFileA("EtsPendingDownload.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        if (marker == INVALID_HANDLE_VALUE) return Fail("creating new download recovery record");
        markerCreated = true;
        char record[512];
        int recordLength = _snprintf(record, sizeof(record), "ETS-DOWNLOAD-1\n%s\n%s\n", digest, snapshot);
        bool saved = recordLength > 0 && recordLength < sizeof(record) &&
            WriteFile(marker, record, recordLength, &written, NULL) &&
            written == static_cast<DWORD>(recordLength) && FlushFileBuffers(marker);
        if (!CloseHandle(marker)) saved = false;
        return saved ? true : Fail("flushing download recovery record");
    }

    bool Run(HMODULE backend)
    {
        if (!markerCreated || pinned == INVALID_HANDLE_VALUE || completed) return Fail("download was not prepared");
        BYTE *base = reinterpret_cast<BYTE *>(backend);
        IMAGE_DOS_HEADER *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
        IMAGE_NT_HEADERS *nt = reinterpret_cast<IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
        IMAGE_IMPORT_DESCRIPTOR *imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(
            base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        PDWORD *slot = NULL;
        for (; imports->Name; ++imports)
        {
            if (_stricmp(reinterpret_cast<char *>(base + imports->Name), "hstcom32.dll") ||
                !imports->OriginalFirstThunk) continue;
            IMAGE_THUNK_DATA *names = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imports->OriginalFirstThunk);
            IMAGE_THUNK_DATA *slots = reinterpret_cast<IMAGE_THUNK_DATA *>(base + imports->FirstThunk);
            for (; names->u1.AddressOfData; ++names, ++slots)
            {
                if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
                IMAGE_IMPORT_BY_NAME *name = reinterpret_cast<IMAGE_IMPORT_BY_NAME *>(
                    base + reinterpret_cast<DWORD>(names->u1.AddressOfData));
                if (!strcmp(reinterpret_cast<char *>(name->Name), "messageControl")) slot = &slots->u1.Function;
            }
        }
        if (!slot) return Fail("locating vendor transport import");
        EtsMessageControl original = reinterpret_cast<EtsMessageControl>(*slot);
#ifndef ETS_LOADER_AUDIT
        HMODULE transport = GetModuleHandleA("hstcom32.dll");
        if (!transport || original != reinterpret_cast<EtsMessageControl>(GetProcAddress(transport, "messageControl")))
            return Fail("unexpected vendor transport import");
#endif
        EtsLoaderVerification verifier(original, !transportOnly);
        if (transportOnly)
            fputs("ETS DOWNLOAD WARNING transport-only: bulk RAM is not read-back verified; silent corruption may go undetected.\n", stdout);
        DWORD protection, ignored;
        if (!VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &protection)) return Fail("installing verification boundary");
        *slot = reinterpret_cast<PDWORD>(EtsDownloadMessage);
        etsDownloadVerifier = &verifier;
        if (!VirtualProtect(slot, sizeof(*slot), protection, &ignored))
        { etsDownloadVerifier = NULL; return Fail("protecting verification boundary"); }
        typedef int (__cdecl *Load)(const char *, const char *, const char *);
        Load load = reinterpret_cast<Load>(GetProcAddress(backend, "dbg_load"));
        char environment[2] = {0, 0};
        DWORD started = GetTickCount();
        int status = load ? load(snapshot, environment, "") : -1;
        printf("ETS DOWNLOAD vendor status=%d acknowledged bytes=%lu immediately verified bytes=%lu transport failed=%d transfer milliseconds=%lu\n",
            status, verifier.WrittenBytes(), verifier.VerifiedBytes(), verifier.Failed(), GetTickCount() - started);
        fflush(stdout);
        DWORD verificationStarted = GetTickCount();
        bool accepted = status >= 0 && !verifier.Failed() && verifier.WrittenBytes() &&
            (transportOnly || VerifySections(verifier));
        printf("ETS DOWNLOAD mode=%s accepted=%d verification milliseconds=%lu total milliseconds=%lu\n",
            transportOnly ? "transport" : "full", accepted,
            GetTickCount() - verificationStarted, GetTickCount() - started);
        fflush(stdout);
        if (!VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &protection))
        { etsDownloadVerifier = NULL; return Fail("restoring transport boundary"); }
        *slot = reinterpret_cast<PDWORD>(original);
        etsDownloadVerifier = NULL;
        if (!VirtualProtect(slot, sizeof(*slot), protection, &ignored) || !accepted)
            return Fail("vendor transfer or selected download verification");
        EtsReadState read = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
        MSB before, after;
        DWORD initialThread = 0, finalThread = 0;
        if (!read || !SelectEventThread(backend, &initialThread) || ReadStepSnapshot(read, before) ||
            before.msb_protmf != 1 || before.msb_cs != 0x18 || before.msb_eip != entry ||
            before.msb_ss != 0x20 || (before.msb_eflags & 0x100) ||
            !ExecuteBounded(backend, true, 0, 3) || !SelectEventThread(backend, &finalThread) ||
            ReadStepSnapshot(read, after)) return Fail("entry-jump bootstrap stop verification");
        before.msb_event = 1;
        before.msb_eip = destination;
        if (initialThread != finalThread || !SameStepContext(before, after))
            return Fail("entry-jump register or event-thread verification");
        if (!DeleteFileA("EtsPendingDownload.bin")) return Fail("removing completed download record");
        completed = true;
        printf("BRIDGE DOWNLOADED %s %lX\n", digest, after.msb_eip);
        return true;
    }

    bool Inspect(HMODULE backend)
    {
        EtsReadState read = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
        MSB state;
        DWORD thread = 0;
        if (!read || !SelectEventThread(backend, &thread) || ReadStepSnapshot(read, state))
            return Fail("reading failed-download context");
        printf("DOWNLOAD DIAG event=%u CS:EIP=%04X:%08lX SS:ESP=%04X:%08lX flags=%08lX\n",
            state.msb_event, state.msb_cs, state.msb_eip, state.msb_ss, state.msb_esp, state.msb_eflags);
        fflush(stdout);
        EtsReadMemory memory = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pread"));
        PTR386 pointer;
        pointer.offset = inspectionAddress;
        pointer.selector = 0x18;
        BYTE first[1024], second[1024];
        memset(first, 0x55, sizeof(first));
        memset(second, 0xaa, sizeof(second));
        if (!memory || memory(&pointer, 64, first) || memory(&pointer, 64, second))
            return Fail("reading diagnostic window");
        const BYTE *expected = FileBytes(inspectionAddress, 64);
        printf("DOWNLOAD DIAG address=%08lX expected=", inspectionAddress);
        for (DWORD i = 0; i < 64; ++i) printf("%02X", expected[i]);
        printf("\nDOWNLOAD DIAG actual=");
        for (DWORD j = 0; j < 64; ++j) printf("%02X", first[j]);
        puts("");
        bool matches = !memcmp(first, expected, 64) && !memcmp(second, expected, 64);
        printf("DOWNLOAD DIAG consistent=%d matches=%d\n", !memcmp(first, second, 64), matches);
        puts("DOWNLOAD DIAG compared one 64-byte window; retained record. No load, execution, memory/register writes, or recovery performed.");
        EtsMessageControl control = TargetControl();
        if (!control || state.msb_protmf != 1 || state.msb_fs != 0x28)
            return Fail("kernel metadata requires protected mode and FS selector 0028");
        EtsLoaderVerification verifier(control);
        BYTE rawCode[64], rawData[64], block[400];
        if (!ProbeRead(verifier, inspectionAddress, 0x18, rawCode, sizeof(rawCode)) ||
            !ProbeRead(verifier, inspectionAddress, 0x20, rawData, sizeof(rawData)))
            return Fail("reading raw diagnostic windows");
        printf("DOWNLOAD DIAG raw-code=");
        for (DWORD raw = 0; raw < sizeof(rawCode); ++raw) printf("%02X", rawCode[raw]);
        printf("\nDOWNLOAD DIAG raw-data=");
        for (DWORD dataByte = 0; dataByte < sizeof(rawData); ++dataByte) printf("%02X", rawData[dataByte]);
        puts("");
        bool readShapes = !memcmp(first, rawCode, sizeof(rawCode)) &&
            !memcmp(rawCode, rawData, sizeof(rawCode));
        if (inspectionAddress == 0x300000 || inspectionAddress == 0x380000)
        {
            DWORD blockAddress = inspectionAddress == 0x300000 ? 0x2fff10 : 0x37ff80;
            if (!FileBytes(blockAddress, sizeof(block)) || !ProbeRead(verifier, blockAddress, 0x18, block, sizeof(block)))
                return Fail("reading overlapping diagnostic block");
            const BYTE *slice = block + inspectionAddress - blockAddress;
            printf("DOWNLOAD DIAG block-address=%08lX actual=", blockAddress);
            for (DWORD blockByte = 0; blockByte < sizeof(block); ++blockByte) printf("%02X", block[blockByte]);
            puts("");
            printf("DOWNLOAD DIAG overlapping-block=%08lX slice=", blockAddress);
            for (DWORD sliceByte = 0; sliceByte < sizeof(rawCode); ++sliceByte) printf("%02X", slice[sliceByte]);
            puts("");
            readShapes = readShapes && !memcmp(rawCode, slice, sizeof(rawCode));
        }
        printf("DOWNLOAD DIAG read-shapes-consistent=%d\n", readShapes);
        BYTE request[12], a[1024], b[1024], kernel[64];
        WORD length = 8, command = 23, selector = state.msb_fs, descriptors = 1;
        memcpy(request, &length, 2);
        memcpy(request + 2, &command, 2);
        memcpy(request + 4, &selector, 2);
        memcpy(request + 6, &descriptors, 2);
        if (verifier.Message(request, a, 0) || verifier.Message(request, b, 0) || memcmp(a + 4, b + 4, 8))
            return Fail("inconsistent kernel FS descriptor");
        const BYTE *descriptor = a + 4;
        DWORD base = descriptor[2] | (static_cast<DWORD>(descriptor[3]) << 8) |
            (static_cast<DWORD>(descriptor[4]) << 16) | (static_cast<DWORD>(descriptor[7]) << 24);
        DWORD limit = descriptor[0] | (static_cast<DWORD>(descriptor[1]) << 8) |
            (static_cast<DWORD>(descriptor[6] & 0xf) << 16);
        if (descriptor[6] & 0x80) limit = (limit << 12) | 0xfff;
        if ((descriptor[5] & 0x9e) != 0x92 || limit < 63 || base > 0x7ffffffUL - sizeof(kernel) ||
            !ProbeRead(verifier, base, 0x20, kernel, sizeof(kernel)))
            return Fail("unsupported or unreadable kernel FS window");
        printf("DOWNLOAD DIAG kernel-fs-base=%08lX limit=%08lX actual=", base, limit);
        for (DWORD k = 0; k < sizeof(kernel); ++k) printf("%02X", kernel[k]);
        puts("");
        const DWORD indices[5] = {2, 3, 5, 6, 7};
        length = 12;
        command = 59;
        DWORD count = 4;
        memcpy(request, &length, 2);
        memcpy(request + 2, &command, 2);
        memcpy(request + 8, &count, 4);
        for (DWORD item = 0; item < 5; ++item)
        {
            memcpy(request + 4, &indices[item], 4);
            if (verifier.Message(request, a, 0) || verifier.Message(request, b, 0) || memcmp(a + 4, b + 4, count))
                return Fail("inconsistent kernel loader item");
            DWORD value;
            memcpy(&value, a + 4, sizeof(value));
            printf("DOWNLOAD DIAG loader-item=%lu value=%08lX\n", indices[item], value);
        }
        if (!ProbeContext(backend, read, state, thread)) return Fail("kernel metadata context changed");
        if (!readShapes) return Fail("protected-memory read paths or window shapes disagree");
        return matches;
    }

    bool Probe(HMODULE backend, bool loaderBlocks = false)
    {
        const DWORD addresses[2] = {loaderBlocks ? 0x2fff10 : 0x300000, loaderBlocks ? 0x37ff80 : 0x380000};
        const DWORD count = loaderBlocks ? 400 : 64;
        const WORD selector = loaderBlocks ? 0x18 : 0x20;
        if (!FileBytes(addresses[0], count) || !FileBytes(addresses[1], count))
            return Fail("probe windows are not backed by the recorded image");
        EtsReadState read = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
        EtsMessageControl control = TargetControl();
        MSB state;
        DWORD thread = 0;
        if (!control || !read || !SelectEventThread(backend, &thread) || ReadStepSnapshot(read, state) ||
            state.msb_protmf != 1 || state.msb_cs != 0x18 || state.msb_ss != 0x20 ||
            state.msb_eip != entry || (state.msb_eflags & 0x100) || (state.msb_dreg[7] & 0xff))
            return Fail("probe requires unchanged pre-startup context with no TF or enabled breakpoints");
        EtsLoaderVerification verifier(control);
        struct Record
        {
            DWORD magic, version, thread, addresses[2], count;
            WORD writeSelector, restoreSelector;
            DWORD restoreChunk;
            char sha256[65];
            MSB state;
            BYTE originals[2][400];
        } record;
        ZeroMemory(&record, sizeof(record));
        record.magic = 0x45544450;
        record.version = 2;
        record.thread = thread;
        memcpy(record.addresses, addresses, sizeof(addresses));
        record.count = count;
        record.writeSelector = selector;
        record.restoreSelector = 0x20;
        record.restoreChunk = 64;
        memcpy(record.sha256, digest, sizeof(digest));
        record.state = state;
        BYTE code[400], observed[400];
        printf("DOWNLOAD PROBE window-bytes=%lu write-selector=%04X restore-selector=0020 restore-chunk=64\n",
            count, selector);
        printf("DOWNLOAD PROBE thread=%lu CS:EIP=%04X:%08lX SS:ESP=%04X:%08lX flags=%08lX\n",
            thread, state.msb_cs, state.msb_eip, state.msb_ss, state.msb_esp, state.msb_eflags);
        for (DWORD site = 0; site < 2; ++site)
        {
            if (!ProbeRead(verifier, addresses[site], 0x20, record.originals[site], count) ||
                !ProbeRead(verifier, addresses[site], 0x18, code, count) ||
                memcmp(code, record.originals[site], count))
                return Fail("probe code/data selectors disagree; no writes attempted");
            printf("DOWNLOAD PROBE baseline address=%08lX actual=", addresses[site]);
            for (DWORD byte = 0; byte < count; ++byte) printf("%02X", record.originals[site][byte]);
            puts("");
        }
        if (!ProbeContext(backend, read, state, thread)) return Fail("probe context changed before journaling");
        directory = CreateFileA(".", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (directory == INVALID_HANDLE_VALUE) return Fail("pinning probe directory");
        HANDLE journal = CreateFileA("EtsPendingDownloadProbe.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        if (journal == INVALID_HANDLE_VALUE) return Fail("creating new probe journal");
        DWORD written = 0;
        bool saved = WriteFile(journal, &record, sizeof(record), &written, NULL) &&
            written == sizeof(record) && FlushFileBuffers(journal);
        if (!CloseHandle(journal)) saved = false;
        if (!saved) return Fail("flushing probe journal; no writes attempted");

        BYTE patterns[2][400];
        if (loaderBlocks)
        {
            memcpy(patterns[0], FileBytes(addresses[0], count), count);
            memcpy(patterns[1], FileBytes(addresses[1], count), count);
        }
        else for (DWORD p = 0; p < count; ++p)
        {
            patterns[0][p] = static_cast<BYTE>(p ^ 0x5a);
            patterns[1][p] = static_cast<BYTE>(p ^ 0xa5);
        }
        bool alias = false;
        if (!ProbeContext(backend, read, state, thread) ||
            !ProbeWrite(verifier, addresses[0], patterns[0], count, selector) ||
            !ProbeRead(verifier, addresses[1], 0x20, observed, count))
            return Fail("probe interrupted; preserve both recovery records");
        alias = memcmp(observed, record.originals[1], count) != 0;
        if (!alias)
        {
            if (!ProbeContext(backend, read, state, thread) ||
                !ProbeWrite(verifier, addresses[1], patterns[1], count, selector) ||
                !ProbeRead(verifier, addresses[0], 0x20, observed, count))
                return Fail("probe interrupted; preserve both recovery records");
            alias = memcmp(observed, patterns[0], count) != 0;
        }
        for (DWORD restore = 0; restore < 2; ++restore)
            for (DWORD offset = 0; offset < count; offset += record.restoreChunk)
            {
                DWORD chunk = count - offset < record.restoreChunk ? count - offset : record.restoreChunk;
                if (!ProbeContext(backend, read, state, thread) ||
                    !ProbeWrite(verifier, addresses[restore] + offset,
                        record.originals[restore] + offset, chunk, record.restoreSelector))
                    return Fail("probe restore unconfirmed; preserve both recovery records");
            }
        for (DWORD check = 0; check < 2; ++check)
            if (!ProbeRead(verifier, addresses[check], 0x20, observed, count) ||
                memcmp(observed, record.originals[check], count) ||
                !ProbeRead(verifier, addresses[check], 0x18, observed, count) ||
                memcmp(observed, record.originals[check], count))
                return Fail("probe final restore mismatch; preserve both recovery records");
        if (!ProbeContext(backend, read, state, thread))
            return Fail("probe final context unconfirmed; preserve both records");
        printf("DOWNLOAD PROBE cross-window-change=%d within-session-restored=1 executed=0; both records retained.\n", alias);
        return Fail("probe restoration requires independent reconnect validation; journal retained");
    }
};

#endif
