#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <io.h>
#include <stdarg.h>
#define TNT
#include <dilintf.h>

static const DWORD site = 0x200000;
static BYTE target[256];
static BYTE journalBytes[2048];
static DWORD journalSize = 0, journalPosition = 0;
static bool journalExists = false;
static char output[1024];
static DWORD outputLength = 0;
static MSB stopped;
static DWORD selected = 7;
static int writes = 0;
static int registerWrites = 0;
static bool corruptWrite = false;
static bool failSet = false;
static WORD goEvent = 3;
static DWORD goIp = site + 1;
static bool sawTrap = false;
static DWORD eventThread = 7, goThread = 7;
static int failWriteAt = 0, failReadAt = 0, reads = 0;
static bool failFlush = false;
static bool flushed = false, writeBeforeFlush = false, sawBothTraps = false;
static bool corruptRegistersWrite = false, goFails = false;
static bool failWriteAfter = false, sawDurableJournal = false;
static bool changeContextAfterWrite = false;
static bool shortMemoryRead = false;
static bool failSetAfter = false, stepArmedWithoutDurable = false, stepGoSawDurable = false;
static bool atomicGoSawInterruptsDisabled = false;
static bool ignoreClear = false;
static bool changeContextOnStepArm = false;
static bool shortRegisters = false, shortRegistersAfterGo = false, shortRegistersAfterClear = false;
static int goCalls = 0, failSetAt = 0, registerReads = 0, selections = 0;
static int itemReads = 0, itemWrites = 0;
static DWORD debugMode = 0;
static bool sawDurableJump = false;

static HANDLE WINAPI FakeCreateFile(LPCSTR name, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
                                    DWORD creation, DWORD, HANDLE)
{
    if (strcmp(name, "EtsPendingBreakpoint.bin")) return INVALID_HANDLE_VALUE;
    if (creation == CREATE_NEW)
    {
        if (journalExists) return INVALID_HANDLE_VALUE;
        journalExists = true;
        journalSize = 0;
    }
    else if (creation != OPEN_EXISTING || !journalExists) return INVALID_HANDLE_VALUE;
    journalPosition = 0;
    return reinterpret_cast<HANDLE>(123);
}
static BOOL WINAPI FakeCloseHandle(HANDLE handle)
{
    return handle == reinterpret_cast<HANDLE>(123) ? TRUE : CloseHandle(handle);
}
static BOOL WINAPI FakeWriteFile(HANDLE handle, LPCVOID data, DWORD count, LPDWORD written, LPOVERLAPPED)
{
    if (handle != reinterpret_cast<HANDLE>(123) || journalPosition + count > sizeof(journalBytes)) return FALSE;
    memcpy(journalBytes + journalPosition, data, count);
    journalPosition += count;
    journalSize = journalPosition;
    *written = count;
    return TRUE;
}
static BOOL WINAPI FakeReadFile(HANDLE handle, LPVOID data, DWORD count, LPDWORD received, LPOVERLAPPED)
{
    if (handle != reinterpret_cast<HANDLE>(123)) return FALSE;
    DWORD available = journalSize - journalPosition;
    *received = count < available ? count : available;
    memcpy(data, journalBytes + journalPosition, *received);
    journalPosition += *received;
    return TRUE;
}
static DWORD WINAPI FakeGetFileSize(HANDLE, LPDWORD high) { *high = 0; return journalSize; }
static BOOL WINAPI FakeFlush(HANDLE) { flushed = !failFlush; return flushed; }
static BOOL WINAPI FakeDelete(LPCSTR name)
{
    if (strcmp(name, "EtsPendingBreakpoint.bin") || !journalExists) return FALSE;
    journalExists = false;
    return TRUE;
}
static DWORD WINAPI FakeAttributes(LPCSTR)
{
    if (journalExists) return FILE_ATTRIBUTE_NORMAL;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return 0xffffffffUL;
}
static int __cdecl CapturePrintf(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int n = _vsnprintf(output + outputLength, sizeof(output) - outputLength - 1, format, args);
    va_end(args);
    if (n > 0) outputLength += n;
    return n;
}
static int __cdecl CapturePuts(const char *text) { return CapturePrintf("%s\n", text); }

static int __cdecl FakeRead(PTR386 *pointer, long count, UCHAR *buffer)
{
    if (++reads == failReadAt) return -1;
    if ((pointer->selector != 0x18 && pointer->selector != 0x20) || pointer->offset < site || count < 0 ||
        pointer->offset - site + count > sizeof(target)) return -1;
    memcpy(buffer, target + pointer->offset - site,
           shortMemoryRead && pointer->selector == 0x20 ? count - 1 : count);
    return 0;
}

static int __cdecl FakeWrite(PTR386 *pointer, long count, UCHAR *buffer)
{
    if ((pointer->selector != 0x18 && pointer->selector != 0x20) || pointer->offset < site ||
        count < 1 || pointer->offset - site + count > sizeof(target) ||
        (pointer->selector == 0x18 && count != 1)) return -1;
    ++writes;
    if (pointer->selector == 0x18 && (!journalExists || !flushed)) writeBeforeFlush = true;
    if (writes == failWriteAt && !failWriteAfter) return -1;
    memcpy(target + pointer->offset - site, buffer, count);
    if (corruptWrite) target[1] ^= 1;
    if (changeContextAfterWrite) ++stopped.msb_eax;
    return writes == failWriteAt ? -1 : 0;
}

static int __cdecl FakeRegisters(MSB *state)
{
    ++registerReads;
    if (shortRegisters || (shortRegistersAfterGo && goCalls) ||
        (shortRegistersAfterClear && goCalls && !(stopped.msb_eflags & 0x100)))
        memcpy(state, &stopped, offsetof(MSB, msb_eflags));
    else *state = stopped;
    return 0;
}
static int __cdecl FakeSet(DWORD, MSB *state)
{
    ++registerWrites;
    if (failSet && !failSetAfter) return -1;
    if (selected != eventThread) return -1;
    if (state->msb_eip != stopped.msb_eip && !(state->msb_eflags & 0x100))
    {
        DWORD magic = 0;
        if (journalSize >= 4) memcpy(&magic, journalBytes, 4);
        sawDurableJump = journalExists && flushed && magic == 0x4554534a && journalSize == 96;
    }
    if (state->msb_eflags & 0x100)
    {
        DWORD magic = 0;
        if (journalSize >= 4) memcpy(&magic, journalBytes, 4);
        if (!journalExists || !flushed || magic != 0x45545354)
            stepArmedWithoutDurable = true;
    }
    if (registerWrites == failSetAt) return -1;
    if (ignoreClear && !(state->msb_eflags & 0x100)) return 0;
    stopped = *state;
    if (changeContextOnStepArm && (state->msb_eflags & 0x100)) ++stopped.msb_eax;
    if (corruptRegistersWrite) target[70] ^= 1;
    return failSet ? -1 : 0;
}
static int __cdecl FakeEvent(DWORD *thread) { *thread = eventThread; return 0; }
static int __cdecl FakeCurrent(DWORD *thread) { *thread = selected; return 0; }
static int __cdecl FakeGo()
{
    ++goCalls;
    sawTrap = target[0] == 0xcc;
    sawBothTraps = target[0] == 0xcc && target[16] == 0xcc;
    DWORD magic = 0, count = 0;
    if (journalSize >= 8)
    {
        memcpy(&magic, journalBytes, 4);
        memcpy(&count, journalBytes + 4, 4);
    }
    sawDurableJournal = flushed && magic == 0x4554534d && count == 2 && journalSize == 144 &&
        journalBytes[12] != 0xcc && journalBytes[80] != 0xcc &&
        !memcmp(journalBytes + 12 + 16, journalBytes + 80, 48);
    stepGoSawDurable = journalExists && flushed && magic == 0x45545354 &&
        journalSize == 7 * sizeof(DWORD) && (stopped.msb_eflags & 0x100) != 0;
    DWORD version = 0;
    if (journalSize >= 8) memcpy(&version, journalBytes + 4, 4);
    atomicGoSawInterruptsDisabled = stepGoSawDurable && version == 2 &&
        (stopped.msb_eflags & 0x200) == 0;
    eventThread = goThread;
    stopped.msb_event = goEvent;
    stopped.msb_eip = goIp;
    return goFails ? -1 : goEvent;
}
static void __cdecl FakeBreak(short) {}
static void __cdecl FakeClear() {}
static int __cdecl FakeReadItem(DWORD, long, BYTE *value)
{
    ++itemReads;
    memcpy(value, &debugMode, sizeof(debugMode));
    return 0;
}
static int __cdecl FakeWriteItem(DWORD, long, BYTE *value)
{
    ++itemWrites;
    memcpy(&debugMode, value, sizeof(debugMode));
    return 0;
}
static HMODULE WINAPI FakeGetModuleHandleA(LPCSTR) { return reinterpret_cast<HMODULE>(1); }
static int __cdecl FakeSelect(DWORD thread)
{
    ++selections;
    DWORD previous = selected;
    selected = thread;
    return static_cast<int>(previous);
}

static FARPROC WINAPI FakeGetProcAddress(HMODULE, LPCSTR name)
{
    if (!strcmp(name, "dbg_pread")) return reinterpret_cast<FARPROC>(FakeRead);
    if (!strcmp(name, "dbg_pwrite")) return reinterpret_cast<FARPROC>(FakeWrite);
    if (!strcmp(name, "dbg_rdmsb")) return reinterpret_cast<FARPROC>(FakeRegisters);
    if (!strcmp(name, "dbg_wrmsb_masked")) return reinterpret_cast<FARPROC>(FakeSet);
    if (!strcmp(name, "dbg_get_event_thread")) return reinterpret_cast<FARPROC>(FakeEvent);
    if (!strcmp(name, "dbg_get_RDILIB_thread")) return reinterpret_cast<FARPROC>(FakeCurrent);
    if (!strcmp(name, "dbg_set_RDILIB_thread")) return reinterpret_cast<FARPROC>(FakeSelect);
    if (!strcmp(name, "dbg_go1")) return reinterpret_cast<FARPROC>(FakeGo);
    if (!strcmp(name, "dbg_read_item")) return reinterpret_cast<FARPROC>(FakeReadItem);
    if (!strcmp(name, "dbg_write_item")) return reinterpret_cast<FARPROC>(FakeWriteItem);
    if (!strcmp(name, "CommsBreak")) return reinterpret_cast<FARPROC>(FakeBreak);
    if (!strcmp(name, "CommsClearBreakFlag")) return reinterpret_cast<FARPROC>(FakeClear);
    return NULL;
}

#define GetProcAddress FakeGetProcAddress
#define GetModuleHandleA FakeGetModuleHandleA
#define CreateFileA FakeCreateFile
#define CloseHandle FakeCloseHandle
#define WriteFile FakeWriteFile
#define ReadFile FakeReadFile
#define GetFileSize FakeGetFileSize
#define FlushFileBuffers FakeFlush
#define DeleteFileA FakeDelete
#define GetFileAttributesA FakeAttributes
#define printf CapturePrintf
#define puts CapturePuts
#include "EtsSession.h"
#undef printf
#undef puts
#undef GetModuleHandleA
#undef GetProcAddress

#define CHECK(expression) do { if (!(expression)) { \
    fprintf(stderr, "Recovery test failed at line %d: %s\n", __LINE__, #expression); \
    return 1; } } while (0)

static bool CreateJournal(const EtsBreakpointJournal &journal, bool extra)
{
    HANDLE file = CreateFileA(breakpointJournal, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(file, &journal, sizeof(journal), &written, NULL) && written == sizeof(journal);
    if (ok && extra)
    {
        BYTE trailing = 0;
        ok = WriteFile(file, &trailing, 1, &written, NULL) && written == 1;
    }
    return CloseHandle(file) && ok;
}

static bool ExecuteAndCheck(DWORD address, const char *expected, bool expectTrap)
{
    outputLength = 0;
    output[0] = 0;
    sawTrap = false;
    bool executed = ExecuteBounded(NULL, false, address, 3);
    output[outputLength] = 0;
    return executed && !strcmp(output, expected) && sawTrap == expectTrap;
}

static bool CreateManyJournal(const DWORD *addresses, DWORD count)
{
    DWORD header[2] = {breakpointMultiMagic, count};
    HANDLE file = CreateFileA(breakpointJournal, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    if (!WriteFile(file, header, sizeof(header), &written, NULL) || written != sizeof(header))
        return false;
    for (DWORD i = 0; i < count; ++i)
    {
        EtsBreakpointSite entry;
        entry.address = addresses[i];
        memcpy(entry.original, target + addresses[i] - site, 64);
        if (!WriteFile(file, &entry, sizeof(entry), &written, NULL) || written != sizeof(entry))
            return false;
    }
    return CloseHandle(file) != 0;
}

int main()
{
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);
    PTR386 checkedPointer;
    checkedPointer.selector = 0x20;
    checkedPointer.offset = site;
    BYTE checkedBytes[16];
    for (unsigned int j = 0; j < sizeof(checkedBytes); ++j) target[j] = static_cast<BYTE>(j);
    CHECK(ReadMemoryChecked(FakeRead, checkedPointer, sizeof(checkedBytes), checkedBytes));
    CHECK(!memcmp(checkedBytes, target, sizeof(checkedBytes)));
    shortMemoryRead = true;
    CHECK(!ReadMemoryChecked(FakeRead, checkedPointer, sizeof(checkedBytes), checkedBytes));
    shortMemoryRead = false;
    EtsBreakpointJournal journal;
    journal.magic = 0x45545342;
    journal.address = site;
    for (unsigned int i = 0; i < sizeof(target); ++i) target[i] = static_cast<BYTE>(0x40 + i % 64);
    memcpy(journal.original, target, sizeof(journal.original));
    target[0] = 0xcc;
    ZeroMemory(&stopped, sizeof(stopped));
    stopped.msb_event = 3;
    stopped.msb_cs = 0x18;
    stopped.msb_eip = site + 1;
    CHECK(BreakpointWasHit(true, site, stopped));
    CHECK(!BreakpointWasHit(false, site, stopped));
    stopped.msb_eip = site;
    CHECK(!BreakpointWasHit(true, site, stopped));
    stopped.msb_eip = site + 1;
    stopped.msb_event = 1;
    CHECK(!BreakpointWasHit(true, site, stopped));
    stopped.msb_event = 3;
    stopped.msb_cs = 0x20;
    CHECK(!BreakpointWasHit(true, site, stopped));
    stopped.msb_cs = 0x18;
    CHECK(CreateJournal(journal, false));
    CHECK(RestoreBreakpoint(NULL));
    CHECK(!memcmp(target, journal.original, sizeof(journal.original)));
    CHECK(stopped.msb_eip == site);
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);

    CHECK(CreateJournal(journal, false));
    CHECK(RestoreBreakpoint(NULL));
    CHECK(stopped.msb_eip == site);
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);

    target[0] = 0xcc;
    stopped.msb_eip = site + 1;
    failSet = true;
    CHECK(CreateJournal(journal, false));
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(!memcmp(target, journal.original, sizeof(journal.original)));
    CHECK(stopped.msb_eip == site + 1);
    CHECK(GetFileAttributesA(breakpointJournal) != 0xffffffffUL);
    failSet = false;
    CHECK(RestoreBreakpoint(NULL));
    CHECK(stopped.msb_eip == site);
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);

    target[0] = 0xcc;
    target[1] ^= 1;
    writes = 0;
    CHECK(CreateJournal(journal, false));
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(writes == 0);
    CHECK(GetFileAttributesA(breakpointJournal) != 0xffffffffUL);
    CHECK(DeleteFileA(breakpointJournal));
    target[1] ^= 1;

    writes = 0;
    corruptWrite = true;
    CHECK(CreateJournal(journal, false));
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(writes == 1);
    CHECK(GetFileAttributesA(breakpointJournal) != 0xffffffffUL);
    CHECK(DeleteFileA(breakpointJournal));
    corruptWrite = false;
    memcpy(target, journal.original, sizeof(journal.original));

    writes = 0;
    CHECK(CreateJournal(journal, true));
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(writes == 0);
    CHECK(DeleteFileA(breakpointJournal));

    journal.original[0] = 0xcc;
    CHECK(CreateJournal(journal, false));
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(writes == 0);
    CHECK(DeleteFileA(breakpointJournal));

    journal.original[0] = 0x40;
    memcpy(target, journal.original, sizeof(journal.original));
    stopped.msb_protmf = 1;
    stopped.msb_cs = 0x18;
    stopped.msb_event = 1;
    stopped.msb_eip = site;
    goEvent = 3;
    goIp = site + 1;
    CHECK(ExecuteAndCheck(site, "BRIDGE STOP 3 0 3 200000 1\n", true));
    CHECK(!memcmp(target, journal.original, sizeof(journal.original)));
    CHECK(stopped.msb_eip == site);
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);
    goIp = site;
    CHECK(ExecuteAndCheck(site, "BRIDGE STOP 3 0 3 200000 0\n", true));
    CHECK(!memcmp(target, journal.original, sizeof(journal.original)));
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);
    goEvent = 1;
    CHECK(ExecuteAndCheck(site, "BRIDGE STOP 1 0 1 200000 0\n", true));
    CHECK(!memcmp(target, journal.original, sizeof(journal.original)));
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);
    writes = 0;
    CHECK(ExecuteAndCheck(breakpointMaxAddress + 1,
                          "BRIDGE ERROR breakpoint-address-out-of-range\n", false));
    CHECK(writes == 0);
    CHECK(GetFileAttributesA(breakpointJournal) == 0xffffffffUL);
    DWORD sites[2] = {site, site + 16};
    BYTE original[256];
    memcpy(original, target, sizeof(original));
    stopped.msb_event = 1;
    stopped.msb_eip = site + 100;
    eventThread = 7;
    goThread = 42;
    goEvent = 3;
    goIp = sites[1] + 1;
    writes = 0;
    flushed = false;
    writeBeforeFlush = false;
    outputLength = 0;
    CHECK(ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(sawBothTraps && sawDurableJournal && !writeBeforeFlush && selected == 42);
    CHECK(stopped.msb_eip == sites[1]);
    CHECK(!memcmp(target, original, sizeof(target)));
    output[outputLength] = 0;
    CHECK(!strcmp(output, "BRIDGE STOP 3 0 3 200010 1\n"));
    CHECK(!journalExists);

    DWORD adjacentPair[2] = {site, site + 1};
    reads = writes = registerWrites = 0;
    outputLength = 0;
    CHECK(ExecuteBoundedSites(NULL, false, adjacentPair, 2, 3));
    CHECK(reads == 0 && writes == 0 && registerWrites == 0 && !journalExists);
    CHECK(CreateManyJournal(adjacentPair, 2));
    stopped.msb_event = 3;
    stopped.msb_eip = site + 1; // B after an earlier rewind; it must not become A.
    CHECK(!RestoreBreakpoint(NULL, false));
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(stopped.msb_eip == site + 1 && writes == 0 && registerWrites == 0 && journalExists);
    CHECK(!memcmp(target, original, sizeof(target)));
    CHECK(DeleteFileA(breakpointJournal));
    memcpy(target, original, sizeof(target));

    DWORD adjacent[3] = {site, site + 16, site + 1};
    for (int order = 0; order < 2; ++order)
    {
        adjacent[0] = order ? site + 1 : site;
        adjacent[2] = order ? site : site + 1;
        outputLength = 0;
        output[0] = 0;
        reads = writes = registerWrites = 0;
        CHECK(ExecuteBoundedSites(NULL, false, adjacent, 3, 3));
        output[outputLength] = 0;
        CHECK(!strcmp(output, "BRIDGE ERROR adjacent-breakpoint-addresses\n"));
        CHECK(reads == 0 && writes == 0 && registerWrites == 0 && !journalExists);

        for (int mask = 0; mask < 4; ++mask)
        {
            memcpy(target, original, sizeof(target));
            CHECK(CreateManyJournal(adjacent, 3));
            BYTE recorded[2048];
            DWORD recordedSize = journalSize;
            memcpy(recorded, journalBytes, recordedSize);
            if (mask & 1) target[0] = 0xcc;
            if (mask & 2) target[1] = 0xcc;
            BYTE before[256];
            memcpy(before, target, sizeof(before));
            for (int phase = 0; phase < 2; ++phase)
            {
                // Before rewind, then the indistinguishable already-rewound B.
                stopped.msb_event = 3;
                stopped.msb_eip = site + (phase ? 1 : 2);
                reads = writes = registerWrites = 0;
                CHECK(!RestoreBreakpoint(NULL, false));
                CHECK(!RestoreBreakpoint(NULL, true));
                CHECK(reads == 0 && writes == 0 && registerWrites == 0);
                CHECK(stopped.msb_eip == site + (phase ? 1 : 2));
                CHECK(journalExists && journalSize == recordedSize &&
                      !memcmp(journalBytes, recorded, recordedSize));
                CHECK(!memcmp(target, before, sizeof(target)));
            }
            CHECK(DeleteFileA(breakpointJournal));
        }
    }

    memcpy(target, original, sizeof(target));
    DWORD separated[2] = {site, site + 2};
    CHECK(CreateManyJournal(separated, 2));
    target[0] = target[2] = 0xcc;
    stopped.msb_event = 3;
    stopped.msb_eip = site + 3;
    CHECK(RestoreBreakpoint(NULL, false) && stopped.msb_eip == site + 2);
    CHECK(RestoreBreakpoint(NULL, false) && stopped.msb_eip == site + 2);
    CHECK(RestoreBreakpoint(NULL) && stopped.msb_eip == site + 2 && !journalExists);
    CHECK(!memcmp(target, original, sizeof(target)));

    CHECK(CreateManyJournal(sites, 2));
    target[0] = target[16] = 0xcc;
    stopped.msb_event = 1;
    stopped.msb_eip = site + 100;
    CHECK(RestoreBreakpoint(NULL, false) && journalExists);
    CHECK(!memcmp(target, original, sizeof(target)));
    CHECK(RestoreBreakpoint(NULL) && !journalExists);

    // Interruption after any subset of patches or restores is recoverable.
    for (int mask = 0; mask < 4; ++mask)
    {
        memcpy(target, original, sizeof(target));
        CHECK(CreateManyJournal(sites, 2));
        if (mask & 1) target[0] = 0xcc;
        if (mask & 2) target[16] = 0xcc;
        stopped.msb_event = 3;
        stopped.msb_eip = sites[1] + 1;
        CHECK(RestoreBreakpoint(NULL));
        CHECK(!memcmp(target, original, sizeof(target)));
        CHECK(stopped.msb_eip == sites[1] && !journalExists);
    }

    memcpy(target, original, sizeof(target));
    CHECK(CreateManyJournal(sites, 2));
    target[0] = target[16] = 0xcc;
    target[70] ^= 1;
    writes = 0;
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(writes == 0 && journalExists);
    target[70] ^= 1;
    failWriteAt = 2;
    writes = 0;
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(journalExists && target[0] == original[0] && target[16] == 0xcc);
    failWriteAt = 0;
    CHECK(RestoreBreakpoint(NULL));
    CHECK(!memcmp(target, original, sizeof(target)) && !journalExists);

    CHECK(CreateManyJournal(sites, 2));
    journalBytes[8 + 68 + 4] ^= 1;
    writes = 0;
    CHECK(!RestoreBreakpoint(NULL) && writes == 0 && journalExists);
    CHECK(DeleteFileA(breakpointJournal));
    CHECK(CreateManyJournal(sites, 2));
    memcpy(journalBytes + 8 + 68, journalBytes + 8, 4);
    CHECK(!RestoreBreakpoint(NULL) && writes == 0 && journalExists);
    CHECK(DeleteFileA(breakpointJournal));

    CHECK(CreateManyJournal(sites, 2));
    target[0] = target[16] = 0xcc;
    stopped.msb_event = 3;
    stopped.msb_eip = sites[1] + 1;
    corruptRegistersWrite = true;
    CHECK(!RestoreBreakpoint(NULL) && journalExists);
    corruptRegistersWrite = false;
    target[70] ^= 1;
    CHECK(RestoreBreakpoint(NULL) && !journalExists);

    CHECK(CreateManyJournal(sites, 2));
    target[0] = target[16] = 0xcc;
    stopped.msb_event = 1;
    stopped.msb_eip = sites[1] + 1;
    CHECK(RestoreBreakpoint(NULL));
    CHECK(stopped.msb_eip == sites[1] + 1);

    stopped.msb_event = 1;
    stopped.msb_eip = site + 100;
    writes = 0;
    failWriteAt = 2;
    flushed = false;
    outputLength = 0;
    CHECK(!ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(journalExists && !memcmp(target, original, sizeof(target)));
    failWriteAt = 0;
    CHECK(RestoreBreakpoint(NULL) && !journalExists);

    writes = 0;
    failWriteAt = 2;
    failWriteAfter = true;
    CHECK(!ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(journalExists && !memcmp(target, original, sizeof(target)));
    failWriteAt = 0;
    failWriteAfter = false;
    CHECK(RestoreBreakpoint(NULL) && !journalExists);

    writes = 0;
    failFlush = true;
    flushed = false;
    CHECK(!ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(writes == 0 && journalExists);
    failFlush = false;
    CHECK(DeleteFileA(breakpointJournal));

    writes = 0;
    reads = 0;
    failReadAt = 6;
    CHECK(!ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(writes == 0 && journalExists);
    failReadAt = 0;
    CHECK(DeleteFileA(breakpointJournal));

    stopped.msb_event = 1;
    stopped.msb_eip = site + 100;
    goFails = true;
    writes = 0;
    CHECK(!ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(journalExists && !memcmp(target, original, sizeof(target)));
    goFails = false;
    CHECK(RestoreBreakpoint(NULL) && !journalExists);

    DWORD maximumSites[breakpointMaxCount];
    for (DWORD k = 0; k < breakpointMaxCount; ++k) maximumSites[k] = site + k * 8;
    stopped.msb_event = 1;
    stopped.msb_eip = site + 200;
    goEvent = 3;
    goIp = maximumSites[breakpointMaxCount - 1] + 1;
    writes = 0;
    CHECK(ExecuteBoundedSites(NULL, false, maximumSites, breakpointMaxCount, 3));
    CHECK(writes == 2 * breakpointMaxCount && !journalExists);
    CHECK(stopped.msb_eip == maximumSites[breakpointMaxCount - 1]);
    CHECK(!memcmp(target, original, sizeof(target)));

    DWORD parsed[breakpointMaxCount], parsedCount = 0, duration = 0;
    CHECK(ParseManyCommand("runmany 3 200000 200010\n", parsed, parsedCount, duration));
    CHECK(parsedCount == 2 && parsed[1] == sites[1] && duration == 3);
    CHECK(!ParseManyCommand("runmany 3 100000000\n", parsed, parsedCount, duration));
    CHECK(!ParseManyCommand("runmany 3 200000 trailing\n", parsed, parsedCount, duration));
    CHECK(!ParseManyCommand("runmany 0 200000\n", parsed, parsedCount, duration));
    CHECK(!ParseManyCommand("runmany 3\n", parsed, parsedCount, duration));
    sites[1] = sites[0];
    writes = 0;
    CHECK(ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(writes == 0 && !journalExists);
    sites[1] = site + 16;
    stopped.msb_event = 3;
    stopped.msb_eip = site + 1;
    CHECK(ExecuteBoundedSites(NULL, false, sites, 2, 3));
    CHECK(writes == 0 && !journalExists);
    outputLength = 0;
    output[0] = 0;
    ZeroMemory(&stopped, sizeof(stopped));
    stopped.msb_event = 1;
    stopped.msb_protmf = 1;
    stopped.msb_cs = 0x18;
    stopped.msb_ss = 0x20;
    stopped.msb_eip = site;
    stopped.msb_ebp = site + 0x80;
    stopped.msb_esp = site + 0x40;
    stopped.msb_eflags = 0;
    selected = eventThread = 7;
    writes = 0;
    CHECK(WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 AABB\n"));
    CHECK(writes == 1 && target[0] == 0xaa && target[1] == 0xbb);
    CHECK(WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 FFFFFFFF AABB\n"));
    CHECK(WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 A\n"));
    CHECK(writes == 1);
    CHECK(CreateJournal(journal, false));
    CHECK(WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 11\n"));
    CHECK(writes == 1 && DeleteFileA(breakpointJournal));
    CHECK(!WriteMemoryCommand(NULL, "write 8 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 11\n"));
    CHECK(writes == 1);
    corruptWrite = true;
    CHECK(!WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 1122\n"));
    CHECK(writes == 2);
    corruptWrite = false;
    failWriteAt = 3;
    failWriteAfter = true;
    CHECK(!WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 33\n"));
    CHECK(writes == 3);
    failWriteAt = 0;
    failWriteAfter = false;
    changeContextAfterWrite = true;
    CHECK(!WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 44\n"));
    CHECK(writes == 4);
    changeContextAfterWrite = false;
    stopped.msb_eax = 0;
    shortMemoryRead = true;
    CHECK(!WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 1100\n"));
    CHECK(writes == 5);
    CHECK(strstr(output, "write-outcome-unconfirmed-short-inconsistent-readback-or-context"));
    shortMemoryRead = false;
    // The marker is a fail-closed warning, not permission to repair TF.
    outputLength = 0;
    ZeroMemory(&stopped, sizeof(stopped));
    stopped.msb_event = 1;
    stopped.msb_protmf = 1;
    stopped.msb_cs = 0x18;
    stopped.msb_eip = site;
    selected = eventThread = goThread = 7;
    goEvent = 1;
    goIp = site + 1;
    CHECK(CreateJournal(journal, false));
    BYTE savedJournal[sizeof(EtsBreakpointJournal)];
    memcpy(savedJournal, journalBytes, sizeof(savedJournal));
    outputLength = 0;
    registerReads = selections = registerWrites = goCalls = writes = 0;
    CHECK(ExecuteBounded(NULL, true, 0, 3));
    CHECK(!registerReads && !selections && !registerWrites && !goCalls && !writes &&
          journalExists && journalSize == sizeof(savedJournal) &&
          !memcmp(journalBytes, savedJournal, sizeof(savedJournal)));
    ServiceConsole(NULL);
    CHECK(!registerReads && !writes && journalExists);
    itemReads = itemWrites = 0;
    DebugModeCommand(NULL, true);
    CHECK(!itemReads && !itemWrites && journalExists);
    DebugModeCommand(NULL, false);
    CHECK(itemReads == 1 && !itemWrites && journalExists);
    CHECK(DeleteFileA(breakpointJournal));
    DebugModeCommand(NULL, true);
    CHECK(itemReads == 3 && itemWrites == 1 && debugMode == 1);
    outputLength = 0;
    registerWrites = goCalls = 0;
    flushed = stepArmedWithoutDurable = stepGoSawDurable = false;
    shortRegisters = true;
    CHECK(ExecuteBounded(NULL, true, 0, 3));
    CHECK(!journalExists && !registerWrites && !goCalls);
    shortRegisters = false;
    outputLength = 0;
    CHECK(ExecuteBounded(NULL, true, 0, 3));
    CHECK(stepGoSawDurable && !stepArmedWithoutDurable && registerWrites == 2 &&
          goCalls == 1 && !(stopped.msb_eflags & 0x100) && !journalExists);

    stopped.msb_eip = site;
    stopped.msb_eflags = 0x202;
    CHECK(ExecuteBoundedSites(NULL, true, NULL, 0, 3, true));
    CHECK(atomicGoSawInterruptsDisabled && (stopped.msb_eflags & 0x300) == 0x200 &&
          !journalExists);
    stopped.msb_eip = site;
    stopped.msb_eflags = 0x2;
    CHECK(ExecuteBoundedSites(NULL, true, NULL, 0, 3, true));
    CHECK(atomicGoSawInterruptsDisabled && (stopped.msb_eflags & 0x300) == 0 &&
          !journalExists);
    stopped.msb_eip = site;
    stopped.msb_eflags = 0x202;
    goThread = 42;
    CHECK(!ExecuteBoundedSites(NULL, true, NULL, 0, 3, true));
    CHECK(journalExists && (stopped.msb_eflags & 0x300) == 0x100);
    CHECK(DeleteFileA(breakpointJournal));
    selected = eventThread = goThread = 7;
    stopped.msb_eip = site;
    stopped.msb_eflags = 0x202;
    failSet = failSetAfter = true;
    CHECK(!ExecuteBoundedSites(NULL, true, NULL, 0, 3, true));
    CHECK(journalExists && (stopped.msb_eflags & 0x300) == 0x100);
    EtsInterruptedStepJournal atomicRecord;
    memcpy(&atomicRecord, journalBytes, sizeof(atomicRecord));
    CHECK(atomicRecord.version == 2 && atomicRecord.eflags == 0x202);
    CHECK(DeleteFileA(breakpointJournal));
    failSet = failSetAfter = false;
    stopped.msb_eflags = 0;

    outputLength = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    failFlush = true;
    flushed = false;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(journalExists && !flushed && !registerWrites && !goCalls);
    CHECK(DeleteFileA(breakpointJournal));
    failFlush = false;

    outputLength = 0;
    registerWrites = goCalls = 0;
    flushed = false;
    failSet = failSetAfter = true;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(journalExists && flushed && registerWrites == 1 && !goCalls &&
          (stopped.msb_eflags & 0x100));
    EtsInterruptedStepJournal stepRecord;
    CHECK(journalSize == sizeof(stepRecord));
    memcpy(&stepRecord, journalBytes, sizeof(stepRecord));
    CHECK(stepRecord.magic == 0x45545354 && stepRecord.version == 1 &&
          stepRecord.thread == 7 && stepRecord.event == 1 &&
          stepRecord.cs == 0x18 && stepRecord.eip == site && stepRecord.eflags == 0);
    failSet = failSetAfter = false;
    EtsBreakpointSite invalidSites[breakpointMaxCount];
    DWORD invalidCount = 0;
    bool stepMarker = false;
    CHECK(!ReadBreakpointJournal(invalidSites, invalidCount, NULL, &stepMarker) && stepMarker);
    writes = 0;
    CHECK(!RestoreBreakpoint(NULL));
    CHECK(writes == 0 && registerWrites == 1 && journalExists);
    CHECK(ExecuteBounded(NULL, false, 0, 3));
    CHECK(goCalls == 0 && journalExists);
    CHECK(WriteMemoryCommand(NULL, "write 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200000 11\n"));
    CHECK(writes == 0 && journalExists);
    registerReads = selections = 0;
    ServiceConsole(NULL);
    CHECK(!registerReads && !selections && !writes && journalExists);
    CHECK(DeleteFileA(breakpointJournal));

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    changeContextOnStepArm = true;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 1 && goCalls == 0 && journalExists &&
          (stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));
    changeContextOnStepArm = false;
    stopped.msb_eax = 0;

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    goThread = 42;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 1 && goCalls == 1 && journalExists &&
          (stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    selected = eventThread = goThread = 7;
    registerWrites = goCalls = 0;
    goFails = true;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 1 && goCalls == 1 && journalExists &&
          (stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));
    goFails = false;

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    shortRegistersAfterGo = true;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 1 && goCalls == 1 && journalExists &&
          (stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));
    shortRegistersAfterGo = false;

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    shortRegistersAfterClear = true;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 2 && goCalls == 1 && journalExists &&
          !(stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));
    shortRegistersAfterClear = false;

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    failSetAt = 2;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 2 && goCalls == 1 && journalExists &&
          (stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));
    failSetAt = 0;

    outputLength = 0;
    stopped.msb_eflags = 0;
    stopped.msb_eip = site;
    registerWrites = goCalls = 0;
    ignoreClear = true;
    CHECK(!ExecuteBounded(NULL, true, 0, 3));
    CHECK(registerWrites == 2 && goCalls == 1 && journalExists &&
          (stopped.msb_eflags & 0x100));
    CHECK(DeleteFileA(breakpointJournal));
    ignoreClear = false;
    outputLength = 0;
    ZeroMemory(&stopped, sizeof(stopped));
    stopped.msb_event = 1;
    stopped.msb_protmf = 1;
    stopped.msb_cs = 0x18;
    stopped.msb_ss = 0x20;
    stopped.msb_eip = site;
    stopped.msb_esp = site + 0x40;
    stopped.msb_ebp = site + 0x80;
    selected = eventThread = 7;
    registerWrites = goCalls = writes = 0;
    const char *jump = "setip 7 1 0 1 18 200000 20 200040 200080 0 0 0 0 0 0 0 0 0 0 0 0 200002\n";
    CHECK(SetInstructionCommand(NULL, jump));
    CHECK(stopped.msb_eip == site + 2 && stopped.msb_esp == site + 0x40 &&
          stopped.msb_ebp == site + 0x80 && !stopped.msb_eflags &&
          sawDurableJump && registerWrites == 1 && !goCalls && !writes && !journalExists);
    CHECK(SetInstructionCommand(NULL, jump));
    CHECK(registerWrites == 1 && !journalExists);
    stopped.msb_eip = site;
    failFlush = true;
    CHECK(!SetInstructionCommand(NULL, jump));
    CHECK(registerWrites == 1 && journalExists && stopped.msb_eip == site);
    CHECK(DeleteFileA(breakpointJournal));
    failFlush = false;
    failSet = failSetAfter = true;
    CHECK(!SetInstructionCommand(NULL, jump));
    CHECK(registerWrites == 2 && journalExists && stopped.msb_eip == site + 2);
    CHECK(ExecuteBounded(NULL, false, 0, 3));
    CHECK(!goCalls && !writes && journalExists);
    CHECK(DeleteFileA(breakpointJournal));
    failSet = failSetAfter = false;
    stopped.msb_eip = site;
    ignoreClear = true;
    CHECK(!SetInstructionCommand(NULL, jump));
    CHECK(registerWrites == 3 && journalExists && stopped.msb_eip == site);
    CHECK(DeleteFileA(breakpointJournal));
    ignoreClear = false;
    puts("PASS: native breakpoint recovery uses full-site verification and retains records on failure.");
    return 0;
}
