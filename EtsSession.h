#include <stdlib.h>

typedef int (__cdecl *EtsReadMemory)(PTR386 *, long, UCHAR *);
typedef int (__cdecl *EtsReadState)(MSB *);
typedef int (__cdecl *EtsWriteMasked)(DWORD, MSB *);
typedef void (__cdecl *EtsBreak)(short);

static const char *breakpointJournal = "EtsPendingBreakpoint.bin";

static bool PendingRecoveryRecord()
{
    DWORD attributes = GetFileAttributesA(breakpointJournal);
    return attributes != 0xffffffffUL || GetLastError() != ERROR_FILE_NOT_FOUND;
}

struct EtsWatchdog
{
    HANDLE cancel;
    EtsBreak interrupt;
    DWORD milliseconds;
    LONG fired;
};

static DWORD WINAPI InterruptWatchdog(LPVOID context)
{
    EtsWatchdog *watchdog = static_cast<EtsWatchdog *>(context);
    DWORD status = WaitForSingleObject(watchdog->cancel, watchdog->milliseconds);
    if (status == WAIT_TIMEOUT)
    {
        InterlockedExchange(&watchdog->fired, 1);
        watchdog->interrupt(0);
    }
    else if (status != WAIT_OBJECT_0)
    {
        InterlockedExchange(&watchdog->fired, -1);
        fprintf(stderr, "Execution watchdog wait failed: Win32 %lu\n", GetLastError());
        watchdog->interrupt(0);
    }
    return 0;
}

static int ReadSnapshot(EtsReadState read, MSB &state)
{
    union { MSB state; BYTE response[1024]; } snapshot;
    ZeroMemory(&snapshot, sizeof(snapshot));
    int status = read(&snapshot.state);
    if (status == 0) state = snapshot.state;
    return status;
}

static bool ReadMemoryChecked(EtsReadMemory read, PTR386 pointer, DWORD count, BYTE *result)
{
    BYTE first[1024], second[1024];
    memset(first, 0x55, sizeof(first));
    memset(second, 0xaa, sizeof(second));
    PTR386 again = pointer;
    if (read(&pointer, count, first) != 0 || read(&again, count, second) != 0 ||
        memcmp(first, second, count) != 0)
        return false;
    memcpy(result, first, count);
    return true;
}

static bool SelectEventThread(HMODULE backend, DWORD *threadId = NULL)
{
    typedef int (__cdecl *GetHandle)(DWORD *);
    typedef int (__cdecl *SetHandle)(DWORD);
    GetHandle event = reinterpret_cast<GetHandle>(GetProcAddress(backend, "dbg_get_event_thread"));
    GetHandle current = reinterpret_cast<GetHandle>(GetProcAddress(backend, "dbg_get_RDILIB_thread"));
    SetHandle select = reinterpret_cast<SetHandle>(GetProcAddress(backend, "dbg_set_RDILIB_thread"));
    DWORD handle[256] = {0}, selected[256] = {0}, again[256] = {0};
    if (!event || !current || !select)
        return false;
    bool bootstrap = false;
    if (event(handle) != 0) return false;
    if (select(handle[0]) < 0 || current(selected) != 0 || selected[0] != handle[0] ||
        (!bootstrap && (event(again) != 0 || again[0] != handle[0])))
    {
        fputs("Unable to select and verify the stopped event thread.\n", stderr);
        return false;
    }
    if (threadId) *threadId = handle[0];
    return true;
}

static bool SameStepContext(const MSB &a, const MSB &b)
{
    return a.msb_event == b.msb_event && a.msb_evalue == b.msb_evalue &&
        a.msb_protmf == b.msb_protmf && a.msb_cs == b.msb_cs &&
        a.msb_eip == b.msb_eip && a.msb_ss == b.msb_ss &&
        a.msb_esp == b.msb_esp && a.msb_ebp == b.msb_ebp &&
        a.msb_eflags == b.msb_eflags && a.msb_eax == b.msb_eax &&
        a.msb_ebx == b.msb_ebx && a.msb_ecx == b.msb_ecx &&
        a.msb_edx == b.msb_edx && a.msb_esi == b.msb_esi &&
        a.msb_edi == b.msb_edi && a.msb_cr2 == b.msb_cr2 &&
        a.msb_ds == b.msb_ds && a.msb_es == b.msb_es &&
        a.msb_fs == b.msb_fs && a.msb_gs == b.msb_gs;
}

static int ReadStepSnapshot(EtsReadState read, MSB &state)
{
    union { MSB state; BYTE response[1024]; } first, second;
    if (ReadSnapshot(read, state) != 0) return -1;
    memset(&first, 0x55, sizeof(first));
    memset(&second, 0xaa, sizeof(second));
    if (read(&first.state) != 0 || read(&second.state) != 0 ||
        !SameStepContext(state, first.state) || !SameStepContext(first.state, second.state))
        return -1;
    return 0;
}

static void ServiceConsole(HMODULE backend)
{
    if (PendingRecoveryRecord())
    {
        puts("BRIDGE ERROR pending-breakpoint-recovery-required");
        return;
    }
    EtsReadState registers = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    EtsReadMemory read = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pread"));
    EtsReadMemory write = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pwrite"));
    MSB state;
    if (!registers || !read || !write || ReadSnapshot(registers, state) != 0 ||
        state.msb_event != 255 || state.msb_eax != 10 || state.msb_ecx < 0x100000)
    {
        puts("BRIDGE ERROR not-console-output-monitor-call");
        return;
    }
    PTR386 pointer;
    pointer.selector = 0x20;
    pointer.offset = state.msb_ecx;
    DWORD fields[256] = {0};
    int status = read(&pointer, 20, reinterpret_cast<BYTE *>(fields));
    DWORD count = fields[2], output = fields[1], written = fields[3];
    if (status != 0 || count > 4096 || output < 0x100000 ||
        output > 0x8000000UL - count || written < 0x100000 || written > 0x7fffffc)
    {
        puts("BRIDGE ERROR invalid-console-output-buffer");
        return;
    }
    BYTE bytes[4096] = {0};
    for (DWORD offset = 0; offset < count; offset += 400)
    {
        pointer.offset = output + offset;
        BYTE chunk[1024] = {0};
        DWORD length = count - offset < 400 ? count - offset : 400;
        status = read(&pointer, length, chunk);
        if (status != 0) { puts("BRIDGE ERROR console-output-read"); return; }
        memcpy(bytes + offset, chunk, length);
    }
    pointer.offset = written;
    status = write(&pointer, sizeof(count), reinterpret_cast<BYTE *>(&count));
    DWORD confirmed[256] = {0};
    if (status != 0 || read(&pointer, sizeof(count), reinterpret_cast<BYTE *>(confirmed)) != 0 ||
        confirmed[0] != count)
    {
        puts("BRIDGE ERROR console-acknowledgement");
        return;
    }
    printf("BRIDGE CONSOLE ");
    for (DWORD i = 0; i < count; ++i) printf("%02X", bytes[i]);
    puts("");
}

struct EtsBreakpointJournal { DWORD magic, address; BYTE original[64]; };
struct EtsBreakpointSite { DWORD address; BYTE original[64]; };
// Deliberately not a breakpoint journal: existing recovery must not alter TF.
struct EtsInterruptedStepJournal
{
    DWORD magic, version, thread, event, cs, eip, eflags;
};
static const DWORD breakpointMaxCount = 16;
static const DWORD breakpointMultiMagic = 0x4554534d;
static const DWORD breakpointMinAddress = 0x100000;
static const DWORD breakpointMaxAddress = 0x7ffffc0;

static bool BreakpointWasHit(bool breakpoint, DWORD address, const MSB &stopped)
{
    return breakpoint && stopped.msb_event == 3 && stopped.msb_cs == 0x18 &&
        stopped.msb_eip == address + 1;
}

static bool ValidBreakpointSites(const EtsBreakpointSite *sites, DWORD count, bool *adjacent = NULL)
{
    if (!count || count > breakpointMaxCount) return false;
    for (DWORD i = 0; i < count; ++i)
    {
        if (sites[i].address < breakpointMinAddress || sites[i].address > breakpointMaxAddress ||
            sites[i].original[0] == 0xcc) return false;
        for (DWORD j = 0; j < i; ++j)
        {
            // A rewound hit at B must not look like a fresh hit at A on retry.
            if (sites[i].address == sites[j].address) return false;
            if (sites[i].address + 1 == sites[j].address ||
                sites[j].address + 1 == sites[i].address)
            {
                if (adjacent) *adjacent = true;
                return false;
            }
            DWORD start = sites[i].address > sites[j].address ? sites[i].address : sites[j].address;
            DWORD end1 = sites[i].address + 64, end2 = sites[j].address + 64;
            DWORD end = end1 < end2 ? end1 : end2;
            if (start < end && memcmp(sites[i].original + start - sites[i].address,
                                      sites[j].original + start - sites[j].address, end - start))
                return false;
        }
    }
    return true;
}

static bool ReadBreakpointJournal(EtsBreakpointSite *sites, DWORD &count, bool *adjacent = NULL,
                                  bool *stepMarker = NULL)
{
    HANDLE file = CreateFileA(breakpointJournal, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "Opening breakpoint recovery record failed: Win32 %lu\n", GetLastError());
        return false;
    }
    BYTE data[8 + breakpointMaxCount * sizeof(EtsBreakpointSite)];
    DWORD received = 0;
    DWORD sizeHigh = 0;
    DWORD sizeLow = GetFileSize(file, &sizeHigh);
    BOOL loaded = ReadFile(file, data, sizeof(data), &received, NULL);
    BOOL closed = CloseHandle(file);
    DWORD magic = 0, field = 0;
    if (loaded && closed && sizeHigh == 0 && received == sizeLow && received >= 8)
    {
        memcpy(&magic, data, 4);
        memcpy(&field, data + 4, 4);
        if (magic == 0x45545354 && received == sizeof(EtsInterruptedStepJournal))
        {
            if (stepMarker) *stepMarker = true;
            return false;
        }
        if (magic == 0x45545342 && received == sizeof(EtsBreakpointJournal))
        {
            count = 1;
            sites[0].address = field;
            memcpy(sites[0].original, data + 8, 64);
            return ValidBreakpointSites(sites, count, adjacent);
        }
        if (magic == breakpointMultiMagic && field >= 2 && field <= breakpointMaxCount &&
            received == 8 + field * sizeof(EtsBreakpointSite))
        {
            count = field;
            memcpy(sites, data + 8, count * sizeof(EtsBreakpointSite));
            return ValidBreakpointSites(sites, count, adjacent);
        }
    }
    return false;
}

static bool VerifyBreakpointWindows(EtsReadMemory read, const EtsBreakpointSite *sites,
                                    DWORD count, bool patched, bool allowPartial)
{
    PTR386 pointer;
    pointer.selector = 0x18;
    for (DWORD i = 0; i < count; ++i)
    {
        BYTE bytes[1024] = {0};
        pointer.offset = sites[i].address;
        if (read(&pointer, 64, bytes) != 0) return false;
        for (DWORD k = 0; k < 64; ++k)
        {
            bool siteByte = false;
            for (DWORD j = 0; j < count; ++j)
                if (sites[j].address == sites[i].address + k) siteByte = true;
            BYTE original = sites[i].original[k];
            if (siteByte && allowPartial)
            {
                if (bytes[k] != original && bytes[k] != 0xcc) return false;
            }
            else if (bytes[k] != (siteByte && patched ? 0xcc : original)) return false;
        }
    }
    return true;
}

static bool RestoreBreakpoint(HMODULE backend, bool removeJournal = true,
                              const DWORD *expectedThread = NULL)
{
    EtsBreakpointSite sites[breakpointMaxCount];
    DWORD count = 0;
    bool adjacent = false, stepMarker = false;
    if (!ReadBreakpointJournal(sites, count, &adjacent, &stepMarker))
    {
        fputs(stepMarker ? "Interrupted step record retained; automatic TF/IF recovery is unavailable, target state unconfirmed.\n" :
              adjacent ? "Adjacent breakpoint recovery sites are unsafe; record retained, refusing target writes.\n" :
              "Invalid breakpoint recovery record; refusing target writes.\n", stderr);
        return false;
    }
    EtsReadMemory read = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pread"));
    EtsReadMemory write = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pwrite"));
    EtsReadState registers = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    EtsWriteMasked set = reinterpret_cast<EtsWriteMasked>(GetProcAddress(backend, "dbg_wrmsb_masked"));
    DWORD eventThread = 0, confirmedThread = 0;
    MSB stopped, confirmed;
    PTR386 pointer;
    pointer.selector = 0x18;
    if (!read || !write || !registers || !set ||
        !SelectEventThread(backend, &eventThread) ||
        (expectedThread && *expectedThread != eventThread) ||
        ReadSnapshot(registers, stopped) != 0 ||
        !VerifyBreakpointWindows(read, sites, count, false, true))
    {
        fputs("Recovery target bytes do not match the recorded breakpoint site.\n", stderr);
        return false;
    }
    for (DWORD i = 0; i < count; ++i)
    {
        pointer.offset = sites[i].address;
        if (write(&pointer, 1, sites[i].original) != 0)
        {
            fputs("Breakpoint restoration write failed; recovery record retained.\n", stderr);
            return false;
        }
    }
    if (!VerifyBreakpointWindows(read, sites, count, false, false))
    {
        fputs("Breakpoint restoration verification failed; recovery record retained.\n", stderr);
        return false;
    }
    if (!SelectEventThread(backend, &confirmedThread) || confirmedThread != eventThread ||
        ReadSnapshot(registers, confirmed) != 0 ||
        confirmed.msb_event != stopped.msb_event || confirmed.msb_cs != stopped.msb_cs ||
        confirmed.msb_eip != stopped.msb_eip)
    {
        fputs("Unable to read the stopped event thread during recovery; record retained.\n", stderr);
        return false;
    }
    for (DWORD rewindIndex = 0; rewindIndex < count; ++rewindIndex)
    {
        if (!BreakpointWasHit(true, sites[rewindIndex].address, stopped)) continue;
        stopped.msb_eip = sites[rewindIndex].address;
        if (set(1, &stopped) != 0 || !SelectEventThread(backend, &confirmedThread) ||
            confirmedThread != eventThread ||
            ReadSnapshot(registers, confirmed) != 0 ||
            confirmed.msb_event != 3 || confirmed.msb_cs != 0x18 ||
            confirmed.msb_eip != sites[rewindIndex].address)
        {
            fputs("Breakpoint EIP rewind verification failed; recovery record retained.\n", stderr);
            return false;
        }
        break;
    }
    if (!VerifyBreakpointWindows(read, sites, count, false, false))
    {
        fputs("Breakpoint final verification failed; recovery record retained.\n", stderr);
        return false;
    }
    if (removeJournal && !DeleteFileA(breakpointJournal))
    {
        fprintf(stderr, "Removing breakpoint recovery record failed: Win32 %lu\n", GetLastError());
        return false;
    }
    return true;
}

static bool ExecuteBoundedSites(HMODULE backend, bool step, const DWORD *addresses,
                                DWORD count, DWORD seconds, bool atomicStep = false)
{
    bool breakpoint = !step && count != 0;
    if (count > breakpointMaxCount || (step && count) || (atomicStep && !step) ||
        seconds < 1 || seconds > 10)
    {
        puts("BRIDGE ERROR invalid-breakpoint-count-or-duration");
        return true;
    }
    for (DWORD i = 0; i < count; ++i)
    {
        if (addresses[i] < breakpointMinAddress || addresses[i] > breakpointMaxAddress)
        {
            puts("BRIDGE ERROR breakpoint-address-out-of-range");
            return true;
        }
        for (DWORD j = 0; j < i; ++j)
        {
            if (addresses[i] == addresses[j])
            {
                puts("BRIDGE ERROR duplicate-breakpoint-address");
                return true;
            }
            if (addresses[i] + 1 == addresses[j] || addresses[j] + 1 == addresses[i])
            {
                puts("BRIDGE ERROR adjacent-breakpoint-addresses");
                return true;
            }
        }
    }
    if (PendingRecoveryRecord())
    {
        puts("BRIDGE ERROR pending-breakpoint-recovery-required");
        return true;
    }
    EtsReadState read = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    EtsWriteMasked write = reinterpret_cast<EtsWriteMasked>(GetProcAddress(backend, "dbg_wrmsb_masked"));
    EtsReadMemory readMemory = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pread"));
    EtsReadMemory writeMemory = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pwrite"));
    typedef int (__cdecl *Go)();
    typedef void (__cdecl *ClearBreak)();
    // dbg_go's legacy host-console wrapper is unsafe on this host. Stop on
    // raw monitor calls instead; unsupported calls remain stopped and visible.
    Go go = reinterpret_cast<Go>(GetProcAddress(backend, "dbg_go1"));
    HMODULE transport = GetModuleHandleA("hstcom32.dll");
    EtsBreak interrupt = transport ? reinterpret_cast<EtsBreak>(GetProcAddress(transport, "CommsBreak")) : NULL;
    ClearBreak clear = transport ? reinterpret_cast<ClearBreak>(GetProcAddress(transport, "CommsClearBreakFlag")) : NULL;
#ifdef ETS_LOADER_AUDIT
    interrupt = AuditBreak;
    clear = AuditClear;
#endif
    MSB original;
    DWORD stepThread = 0;
    bool selected = SelectEventThread(backend, &stepThread);
    int stateStatus = selected ?
        (step ? ReadStepSnapshot(read, original) : ReadSnapshot(read, original)) : -1;
    if (!read || !write || !readMemory || !writeMemory || !go || !interrupt || !clear ||
        !selected || stateStatus != 0)
    {
        fprintf(stderr, "Execution setup: read=%d write=%d pread=%d pwrite=%d go=%d interrupt=%d clear=%d select=%d state=%d thread=%lX\n",
            !!read, !!write, !!readMemory, !!writeMemory, !!go, !!interrupt, !!clear,
            selected, stateStatus, stepThread);
        puts("BRIDGE ERROR execution-setup");
        return true;
    }
    if (original.msb_protmf != 1 || original.msb_cs != 0x18 ||
        (original.msb_eflags & 0x100) ||
        ((!step || atomicStep) && (original.msb_dreg[7] & 0xff)))
    {
        puts("BRIDGE ERROR unsupported-context-or-existing-debug-registers");
        return true;
    }
    for (DWORD priorIndex = 0; priorIndex < count; ++priorIndex)
        if (BreakpointWasHit(true, addresses[priorIndex], original))
        {
            puts("BRIDGE ERROR ambiguous-existing-breakpoint-event");
            return true;
        }
    EtsWatchdog watchdog;
    watchdog.cancel = CreateEventA(NULL, TRUE, FALSE, NULL);
    watchdog.interrupt = interrupt;
    watchdog.milliseconds = seconds * 1000;
    watchdog.fired = 0;
    if (!watchdog.cancel)
    {
        puts("BRIDGE ERROR watchdog-event");
        return true;
    }
    int status = 0;
    if (step)
    {
        EtsInterruptedStepJournal record = {
            0x45545354, atomicStep ? 2UL : 1UL, stepThread, original.msb_event, original.msb_cs,
            original.msb_eip, original.msb_eflags
        };
        HANDLE file = CreateFileA(breakpointJournal, GENERIC_WRITE, 0, NULL, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        DWORD written = 0;
        BOOL saved = file != INVALID_HANDLE_VALUE &&
            WriteFile(file, &record, sizeof(record), &written, NULL) &&
            written == sizeof(record) && FlushFileBuffers(file);
        if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) saved = FALSE;
        if (!saved)
        {
            puts("BRIDGE ERROR step-recovery-record-not-saved");
            CloseHandle(watchdog.cancel);
            return false;
        }
        DWORD currentThread = 0;
        MSB current;
        if (!SelectEventThread(backend, &currentThread) || currentThread != stepThread ||
            ReadStepSnapshot(read, current) != 0 || !SameStepContext(current, original))
        {
            puts("BRIDGE ERROR step-context-changed-record-retained");
            CloseHandle(watchdog.cancel);
            return false;
        }
        MSB modified = original;
        modified.msb_eflags |= 0x100;
        if (atomicStep) modified.msb_eflags &= ~0x200UL;
        status = write(1, &modified);
        MSB confirmed;
        if (status == 0 && (!SelectEventThread(backend, &currentThread) ||
            currentThread != stepThread || ReadStepSnapshot(read, confirmed) != 0 ||
            !SameStepContext(confirmed, modified))) status = -1;
    }
    else if (breakpoint)
    {
        PTR386 pointer;
        pointer.selector = 0x18;
        EtsBreakpointSite sites[breakpointMaxCount];
        for (DWORD i = 0; i < count; ++i)
        {
            BYTE bytes[1024] = {0};
            pointer.offset = addresses[i];
            sites[i].address = addresses[i];
            if (readMemory(&pointer, 64, bytes) != 0)
            {
                puts("BRIDGE ERROR breakpoint-original-read-or-existing-int3");
                CloseHandle(watchdog.cancel);
                return true;
            }
            memcpy(sites[i].original, bytes, 64);
        }
        if (!ValidBreakpointSites(sites, count) ||
            !VerifyBreakpointWindows(readMemory, sites, count, false, false))
        {
            puts("BRIDGE ERROR breakpoint-original-read-or-existing-int3");
            CloseHandle(watchdog.cancel);
            return true;
        }
        BYTE record[8 + breakpointMaxCount * sizeof(EtsBreakpointSite)];
        DWORD magic = count == 1 ? 0x45545342 : breakpointMultiMagic;
        DWORD field = count == 1 ? sites[0].address : count;
        memcpy(record, &magic, 4);
        memcpy(record + 4, &field, 4);
        DWORD recordSize;
        if (count == 1)
        {
            memcpy(record + 8, sites[0].original, 64);
            recordSize = 72;
        }
        else
        {
            memcpy(record + 8, sites, count * sizeof(EtsBreakpointSite));
            recordSize = 8 + count * sizeof(EtsBreakpointSite);
        }
        HANDLE file = CreateFileA(breakpointJournal, GENERIC_WRITE, 0, NULL, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        DWORD written = 0;
        BOOL saved = file != INVALID_HANDLE_VALUE &&
            WriteFile(file, record, recordSize, &written, NULL) &&
            written == recordSize && FlushFileBuffers(file);
        if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) saved = FALSE;
        if (!saved)
        {
            puts("BRIDGE ERROR breakpoint-recovery-record-not-saved");
            CloseHandle(watchdog.cancel);
            return false;
        }
        if (!VerifyBreakpointWindows(readMemory, sites, count, false, false))
        {
            puts("BRIDGE ERROR breakpoint-prepatch-verification");
            CloseHandle(watchdog.cancel);
            return false;
        }
        BYTE trap = 0xcc;
        for (DWORD patchIndex = 0; patchIndex < count && status == 0; ++patchIndex)
        {
            pointer.offset = sites[patchIndex].address;
            status = writeMemory(&pointer, 1, &trap);
        }
        if (status == 0 && !VerifyBreakpointWindows(readMemory, sites, count, true, false))
            status = -1;
    }
    if (status != 0)
    {
        int restored = step ? -1 : (!breakpoint || RestoreBreakpoint(backend, false) ? 0 : -1);
        printf("BRIDGE ERROR execution-setup-write %d restore=%d\n", status, restored);
        CloseHandle(watchdog.cancel);
        return false;
    }
    clear();
    HANDLE thread = CreateThread(NULL, 0, InterruptWatchdog, &watchdog, 0, NULL);
    if (!thread)
    {
        status = step ? -1 : (!breakpoint || RestoreBreakpoint(backend, false) ? 0 : -1);
        printf("BRIDGE ERROR watchdog-thread restore=%d\n", status);
        CloseHandle(watchdog.cancel);
        return status == 0;
    }
    int goStatus = go();
    BOOL signaled = SetEvent(watchdog.cancel);
    DWORD joined = WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    CloseHandle(watchdog.cancel);
    clear();
    MSB stopped;
    DWORD stopThread = 0;
    int readStatus = SelectEventThread(backend, &stopThread) ?
        (step ? ReadStepSnapshot(read, stopped) : ReadSnapshot(read, stopped)) : -1;
    DWORD hitAddress = 0;
    if (readStatus == 0)
        for (DWORD i = 0; i < count; ++i)
            if (BreakpointWasHit(true, addresses[i], stopped)) hitAddress = addresses[i];
    bool breakpointHit = hitAddress != 0;
    int restored = step ? -1 : (!breakpoint ||
        (readStatus == 0 && RestoreBreakpoint(backend, false, &stopThread)) ? 0 : -1);
    if (readStatus == 0 && step && stopThread == stepThread && signaled &&
        joined == WAIT_OBJECT_0 && goStatus >= 0 && watchdog.fired >= 0)
    {
        DWORD restoredFlags = atomicStep ? 0x300UL : 0x100UL;
        stopped.msb_eflags = (stopped.msb_eflags & ~restoredFlags) |
            (original.msb_eflags & restoredFlags);
        restored = write(1, &stopped);
    }
    if (!signaled || joined != WAIT_OBJECT_0 || readStatus != 0 || restored != 0 ||
        goStatus < 0 || watchdog.fired < 0)
    {
        printf("BRIDGE ERROR execution go=%d read=%d restore=%d watchdog=%ld\n",
            goStatus, readStatus, restored, watchdog.fired);
        return false;
    }
    MSB confirmed;
    DWORD finalThread = 0;
    if (!SelectEventThread(backend, &finalThread) || finalThread != stopThread ||
        (step ? ReadStepSnapshot(read, confirmed) : ReadSnapshot(read, confirmed)) != 0 ||
        (breakpointHit && (confirmed.msb_event != 3 || confirmed.msb_cs != 0x18 ||
                           confirmed.msb_eip != hitAddress)) ||
        (step && (confirmed.msb_eflags & (atomicStep ? 0x300UL : 0x100UL)) !=
                 (original.msb_eflags & (atomicStep ? 0x300UL : 0x100UL))))
    {
        puts("BRIDGE ERROR execution-register-restore-verification");
        return false;
    }
    if ((breakpoint || step) && !DeleteFileA(breakpointJournal))
    {
        puts(step ? "BRIDGE ERROR step-recovery-record-delete" :
                    "BRIDGE ERROR breakpoint-recovery-record-delete");
        return false;
    }
    printf("BRIDGE STOP %d %ld %X %lX %d\n", goStatus, watchdog.fired,
        confirmed.msb_event, confirmed.msb_eip, breakpointHit ? 1 : 0);
    return true;
}

static bool ExecuteBounded(HMODULE backend, bool step, DWORD address, DWORD seconds)
{
    return ExecuteBoundedSites(backend, step, &address, address ? 1 : 0, seconds);
}

static bool ParseManyCommand(const char *command, DWORD *addresses, DWORD &count, DWORD &seconds)
{
    if (strncmp(command, "runmany ", 8)) return false;
    const char *p = command + 8;
    seconds = 0;
    if (*p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9')
    {
        if (seconds > 10) return false;
        seconds = seconds * 10 + (*p++ - '0');
    }
    if (seconds < 1 || seconds > 10) return false;
    count = 0;
    while (*p == ' ')
    {
        ++p;
        DWORD address = 0, digits = 0;
        while ((*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'F') ||
               (*p >= 'a' && *p <= 'f'))
        {
            if (++digits > 8) return false;
            DWORD digit = *p <= '9' ? *p - '0' : (*p | 32) - 'a' + 10;
            address = address * 16 + digit;
            ++p;
        }
        if (!digits || count == breakpointMaxCount) return false;
        addresses[count++] = address;
    }
    return count && *p == '\n' && p[1] == '\0';
}

static int HexDigit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool MatchesWriteContext(const MSB &s, const DWORD *f)
{
    return s.msb_event == f[1] && s.msb_evalue == f[2] && s.msb_protmf == f[3] &&
        s.msb_cs == f[4] && s.msb_eip == f[5] && s.msb_ss == f[6] &&
        s.msb_esp == f[7] && s.msb_ebp == f[8] && s.msb_eflags == f[9] &&
        s.msb_eax == f[10] && s.msb_ebx == f[11] && s.msb_ecx == f[12] &&
        s.msb_edx == f[13] && s.msb_esi == f[14] && s.msb_edi == f[15] &&
        s.msb_cr2 == f[16] && s.msb_ds == f[17] && s.msb_es == f[18] &&
        s.msb_fs == f[19] && s.msb_gs == f[20];
}

static bool ParseWriteFields(const char *&p, DWORD *fields, char separator)
{
    for (int i = 0; i < 22; ++i)
    {
        int digit, digits = 0;
        while ((digit = HexDigit(*p)) >= 0)
        {
            if (++digits > 8) return false;
            fields[i] = fields[i] * 16 + digit;
            ++p;
        }
        if (!digits || *p++ != (i == 21 ? separator : ' ')) return false;
    }
    return true;
}

static bool SetInstructionCommand(HMODULE backend, const char *command)
{
    DWORD fields[22] = {0};
    const char *p = command + 6;
    if (!ParseWriteFields(p, fields, '\n') || *p ||
        fields[21] < breakpointMinAddress || fields[21] > breakpointMaxAddress)
    { puts("BRIDGE ERROR invalid-setip-command"); return true; }
    if (PendingRecoveryRecord())
    { puts("BRIDGE ERROR pending-breakpoint-recovery-required"); return true; }
    EtsReadState read = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    EtsWriteMasked write = reinterpret_cast<EtsWriteMasked>(GetProcAddress(backend, "dbg_wrmsb_masked"));
    MSB original;
    DWORD thread = 0;
    if (!read || !write || !SelectEventThread(backend, &thread) || thread != fields[0] ||
        ReadStepSnapshot(read, original) != 0 || !MatchesWriteContext(original, fields) ||
        original.msb_protmf != 1 || original.msb_cs != 0x18 || original.msb_ss != 0x20 ||
        (original.msb_event != 1 && original.msb_event != 3) ||
        (original.msb_eflags & 0x100) || (original.msb_dreg[7] & 0xff))
    { puts("BRIDGE ERROR setip-context-changed"); return true; }
    DWORD record[24] = {0x4554534a, 1};
    memcpy(record + 2, fields, sizeof(fields));
    HANDLE file = CreateFileA(breakpointJournal, GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
    DWORD written = 0;
    BOOL saved = file != INVALID_HANDLE_VALUE &&
        WriteFile(file, record, sizeof(record), &written, NULL) &&
        written == sizeof(record) && FlushFileBuffers(file);
    if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) saved = FALSE;
    if (!saved)
    { puts("BRIDGE ERROR setip-record-not-saved"); return false; }
    MSB current;
    if (!SelectEventThread(backend, &thread) || thread != fields[0] ||
        ReadStepSnapshot(read, current) != 0 || !SameStepContext(current, original))
    { puts("BRIDGE ERROR setip-context-changed-record-retained"); return false; }
    MSB changed = original;
    changed.msb_eip = fields[21];
    if (write(1, &changed) != 0 || !SelectEventThread(backend, &thread) || thread != fields[0] ||
        ReadStepSnapshot(read, current) != 0 || !SameStepContext(current, changed) ||
        memcmp(current.msb_dreg, original.msb_dreg, sizeof(original.msb_dreg)))
    { puts("BRIDGE ERROR setip-outcome-unconfirmed-record-retained"); return false; }
    if (!DeleteFileA(breakpointJournal))
    { puts("BRIDGE ERROR setip-record-delete"); return false; }
    printf("BRIDGE IP %lX\n", current.msb_eip);
    return true;
}

static bool WriteMemoryCommand(HMODULE backend, const char *command)
{
    DWORD fields[22] = {0};
    const char *p = command + 6;
    if (!ParseWriteFields(p, fields, ' '))
    { puts("BRIDGE ERROR invalid-write-command"); return true; }
    BYTE bytes[400], confirmed[1024], repeated[1024];
    DWORD count = 0;
    while (HexDigit(*p) >= 0)
    {
        int high = HexDigit(*p++), low = HexDigit(*p++);
        if (low < 0 || count == sizeof(bytes))
        { puts("BRIDGE ERROR invalid-write-command"); return true; }
        bytes[count++] = static_cast<BYTE>(high * 16 + low);
    }
    if (!count || *p != '\n' || p[1] || fields[21] > 0xffffffffUL - count)
    { puts("BRIDGE ERROR invalid-write-command"); return true; }
    if (PendingRecoveryRecord())
    { puts("BRIDGE ERROR pending-breakpoint-recovery-required"); return true; }
    EtsReadState registers = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    EtsReadMemory read = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pread"));
    EtsReadMemory write = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pwrite"));
    MSB state;
    DWORD thread = 0;
    if (!registers || !read || !write || !SelectEventThread(backend, &thread) ||
        ReadSnapshot(registers, state) != 0 || thread != fields[0] ||
        !MatchesWriteContext(state, fields) ||
        state.msb_protmf != 1 || state.msb_cs != 0x18 || state.msb_ss != 0x20 ||
        (state.msb_eflags & 0x100))
    { puts("BRIDGE ERROR write-outcome-unconfirmed-context"); return false; }
    PTR386 pointer;
    pointer.selector = 0x20;
    pointer.offset = fields[21];
    int status = write(&pointer, count, bytes);
    pointer.selector = 0x20;
    pointer.offset = fields[21];
    memset(confirmed, 0x55, sizeof(confirmed));
    memset(repeated, 0xaa, sizeof(repeated));
    int first = status == 0 ? read(&pointer, count, confirmed) : -1;
    pointer.selector = 0x20;
    pointer.offset = fields[21];
    int second = status == 0 ? read(&pointer, count, repeated) : -1;
    if (status != 0 || first != 0 || second != 0 ||
        memcmp(confirmed, repeated, count) || memcmp(bytes, confirmed, count) ||
        !SelectEventThread(backend, &thread) || ReadSnapshot(registers, state) != 0 ||
        thread != fields[0] || !MatchesWriteContext(state, fields))
    { puts("BRIDGE ERROR write-outcome-unconfirmed-short-inconsistent-readback-or-context"); return false; }
    printf("BRIDGE WRITTEN %lu\n", count);
    return true;
}

static void DebugModeCommand(HMODULE backend, bool change)
{
    if (change && PendingRecoveryRecord())
    {
        puts("BRIDGE ERROR pending-breakpoint-recovery-required");
        return;
    }
    typedef int (__cdecl *Item)(DWORD, long, BYTE *);
    Item readItem = reinterpret_cast<Item>(GetProcAddress(backend, "dbg_read_item"));
    Item writeItem = reinterpret_cast<Item>(GetProcAddress(backend, "dbg_write_item"));
    DWORD value[256] = {0};
    int status = readItem ? readItem(0, 4, reinterpret_cast<BYTE *>(value)) : -1;
    DWORD previous = value[0];
    if (change && status == 0)
    {
        value[0] = 1;
        status = writeItem ? writeItem(0, 4, reinterpret_cast<BYTE *>(value)) : -1;
        if (status == 0) status = readItem(0, 4, reinterpret_cast<BYTE *>(value));
        if (status == 0 && value[0] != 1) status = -1;
    }
    if (status != 0) printf("BRIDGE ERROR debug-mode %d\n", status);
    else printf("BRIDGE MODE %lX %lX\n", previous, value[0]);
}

static int SessionCommands(HMODULE backend, bool initiallyRunning = false)
{
    EtsReadMemory read = reinterpret_cast<EtsReadMemory>(GetProcAddress(backend, "dbg_pread"));
    EtsReadState registers = reinterpret_cast<EtsReadState>(GetProcAddress(backend, "dbg_rdmsb"));
    if (!read || !registers)
    {
        fputs("Session read exports missing.\n", stderr);
        return 1;
    }
    if (!SelectEventThread(backend)) return 1;
    puts("BRIDGE READY");
    char command[1024];
    while (fgets(command, sizeof(command), stdin))
    {
        if (!strchr(command, '\n'))
        {
            int c;
            while ((c = getchar()) != '\n' && c != EOF) {}
            puts("BRIDGE ERROR command-too-long");
            continue;
        }
        if (!strcmp(command, "quit\n")) { puts("BRIDGE BYE"); return 0; }
        if (!strcmp(command, "abort\n"))
        {
            typedef int (__cdecl *Abort)();
            Abort abort = reinterpret_cast<Abort>(GetProcAddress(backend, "rdilib_abort"));
            int status = abort ? abort() : -1;
            printf(status >= 0 ? "BRIDGE ABORTED\n" : "BRIDGE ERROR vendor-abort %d\n", status);
            continue;
        }
        if (!strcmp(command, "terminate\n"))
        {
            typedef int (__cdecl *Exit)();
            Exit exitTarget = reinterpret_cast<Exit>(GetProcAddress(backend, "dbg_exit"));
            int status = exitTarget ? exitTarget() : -1;
            if (status < 0)
            {
                printf("BRIDGE ERROR vendor-terminate %d\n", status);
                return 1;
            }
            puts("BRIDGE TERMINATED");
            return 0;
        }
        if (!strncmp(command, "setip ", 6))
        {
            if (!SetInstructionCommand(backend, command)) return 1;
            continue;
        }
        if (!strncmp(command, "write ", 6))
        {
            if (!WriteMemoryCommand(backend, command)) return 1;
            continue;
        }
        if (!strcmp(command, "recover\n") || !strcmp(command, "recover-prepare\n"))
        {
            bool prepare = !strcmp(command, "recover-prepare\n");
            if (RestoreBreakpoint(backend, !prepare))
                puts(prepare ? "BRIDGE RECOVERY-PREPARED" : "BRIDGE RECOVERED");
            else puts("BRIDGE ERROR breakpoint-recovery-failed");
            continue;
        }
        if (!strcmp(command, "debugmode\n") || !strcmp(command, "debugstatus\n"))
        {
            DebugModeCommand(backend, !strcmp(command, "debugmode\n"));
            continue;
        }
        if (!strcmp(command, "console\n")) { ServiceConsole(backend); continue; }
        if (!strcmp(command, "threads\n"))
        {
            typedef int (__cdecl *GetHandle)(DWORD *);
            GetHandle current = reinterpret_cast<GetHandle>(GetProcAddress(backend, "dbg_get_RDILIB_thread"));
            GetHandle event = reinterpret_cast<GetHandle>(GetProcAddress(backend, "dbg_get_event_thread"));
            DWORD c[256] = {0}, e[256] = {0};
            if (!current || !event || current(c) != 0 || event(e) != 0)
                puts("BRIDGE ERROR thread-context-query");
            else printf("BRIDGE THREADS %lX %lX\n", c[0], e[0]);
            continue;
        }
        if (!strcmp(command, "thread-list\n"))
        {
            typedef int (__cdecl *GetHandle)(DWORD *);
            typedef int (__cdecl *FirstThread)();
            typedef int (__cdecl *ThreadValue)(DWORD);
            GetHandle current = reinterpret_cast<GetHandle>(GetProcAddress(backend, "dbg_get_RDILIB_thread"));
            GetHandle event = reinterpret_cast<GetHandle>(GetProcAddress(backend, "dbg_get_event_thread"));
            FirstThread first = reinterpret_cast<FirstThread>(GetProcAddress(backend, "dbg_get_first_thread"));
            ThreadValue name = reinterpret_cast<ThreadValue>(GetProcAddress(backend, "dbg_get_thread_name"));
            ThreadValue priority = reinterpret_cast<ThreadValue>(GetProcAddress(backend, "dbg_get_thread_priority"));
            DWORD selected[256] = {0}, stopped[256] = {0}, ids[3] = {0};
            DWORD count = 0;
            if (!current || !event || !first || current(selected) != 0 || event(stopped) != 0)
            {
                puts("BRIDGE ERROR thread-list-query");
                continue;
            }
            DWORD candidates[] = {selected[0], stopped[0], static_cast<DWORD>(first())};
            DWORD candidateIndex;
            for (candidateIndex = 0; candidateIndex < 3; ++candidateIndex)
            {
                bool duplicate = false;
                if (!candidates[candidateIndex]) continue;
                for (DWORD j = 0; j < count; ++j)
                    duplicate = duplicate || ids[j] == candidates[candidateIndex];
                if (!duplicate) ids[count++] = candidates[candidateIndex];
            }
            printf("BRIDGE THREAD-LIST %lu", count);
            DWORD outputIndex;
            for (outputIndex = 0; outputIndex < count; ++outputIndex)
            {
                DWORD packed = name ? static_cast<DWORD>(name(ids[outputIndex])) : 0;
                int rawPriority = priority ? priority(ids[outputIndex]) : -1;
                printf(" %lX %08lX %X", ids[outputIndex], packed,
                    rawPriority < 0 ? 0xffffUL : static_cast<DWORD>(rawPriority & 0xffff));
            }
            printf(" %lX %lX\n", selected[0], stopped[0]);
            continue;
        }
        unsigned long threadOperation;
        unsigned long threadPriority;
        char threadExtra;
        if (sscanf(command, "thread-suspend %lx %c", &threadOperation, &threadExtra) == 1)
        {
            typedef int (__cdecl *ThreadOperation)(DWORD);
            ThreadOperation suspend =
                reinterpret_cast<ThreadOperation>(GetProcAddress(backend, "dbg_suspend_thread"));
            int status = suspend ? suspend(static_cast<DWORD>(threadOperation)) : -1;
            if (status == 0) printf("BRIDGE THREAD-SUSPENDED %lX\n", threadOperation);
            else printf("BRIDGE ERROR thread-suspend %d\n", status);
            continue;
        }
        if (sscanf(command, "thread-resume %lx %c", &threadOperation, &threadExtra) == 1)
        {
            typedef int (__cdecl *ThreadOperation)(DWORD);
            ThreadOperation resume =
                reinterpret_cast<ThreadOperation>(GetProcAddress(backend, "dbg_resume_thread"));
            int status = resume ? resume(static_cast<DWORD>(threadOperation)) : -1;
            if (status == 0) printf("BRIDGE THREAD-RESUMED %lX\n", threadOperation);
            else printf("BRIDGE ERROR thread-resume %d\n", status);
            continue;
        }
        if (sscanf(command, "thread-priority %lx %lx %c",
                   &threadOperation, &threadPriority, &threadExtra) == 2)
        {
            typedef int (__cdecl *SetPriority)(DWORD, DWORD);
            SetPriority setPriority =
                reinterpret_cast<SetPriority>(GetProcAddress(backend, "dbg_set_thread_priority"));
            int status = setPriority && threadPriority <= 0xffff ?
                setPriority(static_cast<DWORD>(threadOperation), static_cast<DWORD>(threadPriority)) : -1;
            if (status == 0) printf("BRIDGE THREAD-PRIORITY %lX %lX\n",
                                    threadOperation, threadPriority);
            else printf("BRIDGE ERROR thread-priority %d\n", status);
            continue;
        }
        unsigned long portValue, widthValue;
        char portBytes[9] = {0};
        if (sscanf(command, "ioread %lx %lu %c", &portValue, &widthValue, &threadExtra) == 2)
        {
            typedef int (__cdecl *ReadPort)(DWORD, BYTE *, DWORD);
            ReadPort readPort = reinterpret_cast<ReadPort>(GetProcAddress(backend, "dbg_iport"));
            DWORD value = 0;
            int status = readPort && portValue <= 0xffff &&
                (widthValue == 1 || widthValue == 2 || widthValue == 4) ?
                readPort(static_cast<DWORD>(portValue),
                         reinterpret_cast<BYTE *>(&value), static_cast<DWORD>(widthValue)) : -1;
            if (status == 0) printf("BRIDGE IO-READ %lX\n", value);
            else printf("BRIDGE ERROR io-read %d\n", status);
            continue;
        }
        if (sscanf(command, "iowrite %lx %lu %8s %c",
                   &portValue, &widthValue, portBytes, &threadExtra) == 3)
        {
            typedef int (__cdecl *WritePort)(DWORD, const BYTE *, DWORD);
            WritePort writePort = reinterpret_cast<WritePort>(GetProcAddress(backend, "dbg_oport"));
            DWORD value = 0;
            char *invalid = NULL;
            value = strtoul(portBytes, &invalid, 16);
            int status = writePort && portValue <= 0xffff &&
                (widthValue == 1 || widthValue == 2 || widthValue == 4) &&
                invalid && *invalid == 0 &&
                ((widthValue < 4) ? (value < (1UL << (widthValue * 8))) : true) ?
                writePort(static_cast<DWORD>(portValue),
                          reinterpret_cast<const BYTE *>(&value),
                          static_cast<DWORD>(widthValue)) : -1;
            if (status == 0) printf("BRIDGE IO-WRITE\n");
            else printf("BRIDGE ERROR io-write %d\n", status);
            continue;
        }
        unsigned long linearAddress, realReadCount;
        char realExtra;
        if (sscanf(command, "realread %lx %lu %c",
                   &linearAddress, &realReadCount, &realExtra) == 2)
        {
            typedef int (__cdecl *RealRead)(DWORD, long, BYTE *);
            RealRead readReal =
                reinterpret_cast<RealRead>(GetProcAddress(backend, "dbg_rread"));
            BYTE bytes[400];
            if (!readReal || realReadCount == 0 || realReadCount > 400 ||
                linearAddress + realReadCount > 0x100000UL)
                puts("BRIDGE ERROR real-memory-read-invalid");
            else if (readReal(static_cast<DWORD>(linearAddress),
                              static_cast<long>(realReadCount), bytes) != 0)
                puts("BRIDGE ERROR real-memory-read");
            else
            {
                printf("BRIDGE REAL-DATA ");
                for (DWORD i = 0; i < realReadCount; ++i) printf("%02X", bytes[i]);
                puts("");
            }
            continue;
        }
        if (!strcmp(command, "target-info\n"))
        {
            typedef int (__cdecl *Query)();
            typedef int (__cdecl *GetProcess)(DWORD *);
            Query cpu = reinterpret_cast<Query>(GetProcAddress(backend, "rdilib_getTargetCPUType"));
            GetProcess process =
                reinterpret_cast<GetProcess>(GetProcAddress(backend, "dbg_get_process"));
            DWORD processId = 0;
            if (!cpu || !process || process(&processId) != 0)
                puts("BRIDGE ERROR target-info");
            else printf("BRIDGE TARGET-INFO %X %lX\n", cpu(), processId);
            continue;
        }
        if (!strcmp(command, "bad-address\n"))
        {
            typedef DWORD (__cdecl *BadAddress)();
            BadAddress badAddress =
                reinterpret_cast<BadAddress>(GetProcAddress(backend, "rdilib_badaddress"));
            if (!badAddress) puts("BRIDGE ERROR bad-address");
            else printf("BRIDGE BAD-ADDRESS %lX\n", badAddress());
            continue;
        }
        if (!strcmp(command, "hardware-breakpoint-status\n"))
        {
            typedef ULONG (__cdecl *HardwareBreakpointStatus)();
            HardwareBreakpointStatus hardwareBreakpointStatus =
                reinterpret_cast<HardwareBreakpointStatus>(
                    GetProcAddress(backend, "get_hwbpstat"));
            if (!hardwareBreakpointStatus) puts("BRIDGE ERROR hardware-breakpoint-status");
            else printf("BRIDGE HARDWARE-BREAKPOINT-STATUS %lX\n",
                        hardwareBreakpointStatus());
            continue;
        }
        if (!strcmp(command, "debugregs\n"))
        {
            MSB state;
            int status = ReadSnapshot(registers, state);
            if (status != 0) printf("BRIDGE ERROR debug-registers %d\n", status);
            else printf("BRIDGE DEBUG %lX %lX %lX %lX %lX %lX %lX %lX\n",
                state.msb_dreg[0], state.msb_dreg[1], state.msb_dreg[2], state.msb_dreg[3],
                state.msb_dreg[4], state.msb_dreg[5], state.msb_dreg[6], state.msb_dreg[7]);
            continue;
        }
        unsigned long start, rawCount, selectorValue;
        char extraValue;
        if (sscanf(command, "msbread %lx %c", &start, &extraValue) == 1)
        {
            typedef int (__cdecl *ReadMaskedState)(DWORD, MSB *);
            ReadMaskedState readMasked =
                reinterpret_cast<ReadMaskedState>(
                    GetProcAddress(backend, "dbg_rdmsb_masked"));
            MSB state;
            memset(&state, 0xA5, sizeof(state));
            if (!readMasked || start == 0 || start > 0x3fff)
                puts("BRIDGE ERROR masked-registers-invalid");
            else
            {
                int status = readMasked(static_cast<DWORD>(start), &state);
                if (status != 0) printf("BRIDGE ERROR masked-registers %d\n", status);
                else
                {
                    const BYTE *bytes = reinterpret_cast<const BYTE *>(&state);
                    printf("BRIDGE MASKED-REGISTERS ");
                    for (size_t i = 0; i < sizeof(state); ++i) printf("%02X", bytes[i]);
                    puts("");
                }
            }
            continue;
        }
        if (sscanf(command, "exception %lu %lu %c", &start, &rawCount, &extraValue) == 2)
        {
            typedef int (__cdecl *ReadRawTable)(short, short, BYTE *);
            ReadRawTable readException =
                reinterpret_cast<ReadRawTable>(GetProcAddress(backend, "dbg_rdexc"));
            if (!readException || start > 65535 || rawCount == 0 || rawCount > 512 ||
                static_cast<DWORD>(start) > 65535UL - rawCount)
                puts("BRIDGE ERROR exception-query-invalid");
            else
            {
                BYTE bytes[1024];
                memset(bytes, 0xA5, sizeof(bytes));
                int status = readException(static_cast<short>(start),
                                           static_cast<short>(rawCount), bytes);
                if (status != 0) printf("BRIDGE ERROR exception-query %d\n", status);
                else
                {
                    printf("BRIDGE EXCEPTION ");
                    for (DWORD i = 0; i < rawCount; ++i) printf("%02X", bytes[i]);
                    puts("");
                }
            }
            continue;
        }
        if (sscanf(command, "idt %lu %lu %c", &start, &rawCount, &extraValue) == 2)
        {
            typedef int (__cdecl *ReadRawTable)(short, short, BYTE *);
            ReadRawTable readIdt =
                reinterpret_cast<ReadRawTable>(GetProcAddress(backend, "dbg_rdides"));
            if (!readIdt || start > 65535 || rawCount == 0 || rawCount > 512 ||
                static_cast<DWORD>(start) > 65535UL - rawCount)
                puts("BRIDGE ERROR idt-query-invalid");
            else
            {
                BYTE bytes[1024];
                memset(bytes, 0x5A, sizeof(bytes));
                int status = readIdt(static_cast<short>(start),
                                     static_cast<short>(rawCount), bytes);
                if (status != 0) printf("BRIDGE ERROR idt-query %d\n", status);
                else
                {
                    printf("BRIDGE IDT ");
                    for (DWORD i = 0; i < rawCount; ++i) printf("%02X", bytes[i]);
                    puts("");
                }
            }
            continue;
        }
        if (sscanf(command, "selector %lx %c", &selectorValue, &extraValue) == 1)
        {
            typedef int (__cdecl *SelectorInfo)(DWORD, DWORD *, DWORD *, DWORD *);
            typedef int (__cdecl *Descriptor)(DWORD, short, BYTE *);
            SelectorInfo info =
                reinterpret_cast<SelectorInfo>(GetProcAddress(backend, "dbg_selinfo"));
            Descriptor descriptor =
                reinterpret_cast<Descriptor>(GetProcAddress(backend, "dbg_rdsdes"));
            DWORD base = 0, limit = 0, attributes = 0;
            BYTE bytes[1024];
            memset(bytes, 0xCC, sizeof(bytes));
            if (selectorValue > 0xffff || !info || !descriptor ||
                info(selectorValue, &base, &limit, &attributes) != 0 ||
                descriptor(selectorValue, 8, bytes) != 0)
                puts("BRIDGE ERROR selector-query-invalid");
            else
            {
                printf("BRIDGE SELECTOR %lX %lX %lX ", base, limit, attributes);
                for (DWORD i = 0; i < 8; ++i) printf("%02X", bytes[i]);
                puts("");
            }
            continue;
        }
        unsigned long selectorOffset;
        if (sscanf(command, "descriptor %lx %c", &selectorValue, &extraValue) == 1)
        {
            typedef int (__cdecl *Descriptor)(DWORD, short, BYTE *);
            typedef int (__cdecl *DecodeDescriptor)(const BYTE *, DWORD *, DWORD *, DWORD *);
            Descriptor descriptor =
                reinterpret_cast<Descriptor>(GetProcAddress(backend, "dbg_rdsdes"));
            DecodeDescriptor decode =
                reinterpret_cast<DecodeDescriptor>(GetProcAddress(backend, "dbg_desinfo"));
            BYTE bytes[8];
            DWORD base = 0, rawLimit = 0, byteLimit = 0;
            memset(bytes, 0xCC, sizeof(bytes));
            if (selectorValue > 0xffff || !descriptor || !decode ||
                descriptor(static_cast<DWORD>(selectorValue), 8, bytes) != 0 ||
                decode(bytes, &base, &rawLimit, &byteLimit) != 0)
                puts("BRIDGE ERROR descriptor-query-invalid");
            else
            {
                printf("BRIDGE DESCRIPTOR %lX %lX %lX ", base, rawLimit, byteLimit);
                for (DWORD i = 0; i < 8; ++i) printf("%02X", bytes[i]);
                puts("");
            }
            continue;
        }
        if (sscanf(command, "ptolin %lx %lx %c",
                   &selectorValue, &selectorOffset, &extraValue) == 2)
        {
            typedef int (__cdecl *PointerToLinear)(PTR386 *, DWORD *);
            PointerToLinear translate =
                reinterpret_cast<PointerToLinear>(GetProcAddress(backend, "dbg_ptolin"));
            PTR386 pointer;
            DWORD linear = 0;
            pointer.selector = static_cast<USHORT>(selectorValue);
            pointer.offset = static_cast<ULONG>(selectorOffset);
            if (selectorValue > 0xffff || !translate ||
                translate(&pointer, &linear) != 0)
                puts("BRIDGE ERROR linear-translation-invalid");
            else printf("BRIDGE LINEAR %lX\n", linear);
            continue;
        }
        if (!strcmp(command, "step\n"))
        {
            if (!ExecuteBounded(backend, true, 0, 3)) return 1;
            continue;
        }
        if (!strcmp(command, "step-atomic\n"))
        {
            if (!ExecuteBoundedSites(backend, true, NULL, 0, 3, true)) return 1;
            continue;
        }
        unsigned long destination;
        unsigned int seconds;
        char trailing;
        if (!strncmp(command, "runmany", 7))
        {
            DWORD addresses[breakpointMaxCount], count = 0, duration = 0;
            if (!ParseManyCommand(command, addresses, count, duration))
                puts("BRIDGE ERROR invalid-runmany-command");
            else if (!ExecuteBoundedSites(backend, false, addresses, count, duration)) return 1;
            continue;
        }
        if (sscanf(command, "select %lx %c", &destination, &trailing) == 1)
        {
            typedef int (__cdecl *SelectThread)(DWORD);
            SelectThread select = reinterpret_cast<SelectThread>(GetProcAddress(backend, "dbg_set_RDILIB_thread"));
            int status = select ? select(destination) : -1;
            if (status < 0) printf("BRIDGE ERROR select-thread %d\n", status);
            else puts("BRIDGE SELECTED");
            continue;
        }
        if (sscanf(command, "process-select %lx %c", &destination, &trailing) == 1)
        {
            typedef int (__cdecl *SelectProcess)(DWORD);
            typedef int (__cdecl *GetProcess)(DWORD *);
            SelectProcess select =
                reinterpret_cast<SelectProcess>(
                    GetProcAddress(backend, "dbg_set_RDILIB_process"));
            GetProcess get =
                reinterpret_cast<GetProcess>(GetProcAddress(backend, "dbg_get_process"));
            DWORD selectedProcess = 0;
            int status = select && get ? select(static_cast<DWORD>(destination)) : -1;
            if (status < 0 || get == NULL || get(&selectedProcess) != 0 ||
                selectedProcess != static_cast<DWORD>(destination))
                printf("BRIDGE ERROR select-process %d\n", status);
            else printf("BRIDGE PROCESS-SELECTED %lX\n", selectedProcess);
            continue;
        }
        if (sscanf(command, "continue %u %c", &seconds, &trailing) == 1 &&
            seconds >= 1 && seconds <= 10)
        {
            if (!ExecuteBounded(backend, false, 0, seconds)) return 1;
            continue;
        }
        if (sscanf(command, "rununtil %lx %u %c", &destination, &seconds, &trailing) == 2 &&
            seconds >= 1 && seconds <= 10 && destination >= 0x100000)
        {
            if (!ExecuteBounded(backend, false, destination, seconds)) return 1;
            continue;
        }
        if (!strcmp(command, "regs\n"))
        {
            MSB state;
            int status = ReadSnapshot(registers, state);
            if (status != 0) printf("BRIDGE ERROR registers %d\n", status);
            else printf("BRIDGE REGS %X %lX %X %X %lX %X %lX %lX %lX %lX %lX %lX %lX %lX %lX %lX %X %X %X %X\n",
                state.msb_event, state.msb_evalue, state.msb_protmf, state.msb_cs,
                state.msb_eip, state.msb_ss, state.msb_esp, state.msb_ebp, state.msb_eflags,
                state.msb_eax, state.msb_ebx, state.msb_ecx, state.msb_edx,
                state.msb_esi, state.msb_edi, state.msb_cr2,
                state.msb_ds, state.msb_es, state.msb_fs, state.msb_gs);
            continue;
        }
        unsigned int selector, count;
        unsigned long address;
        char extra;
        if (sscanf(command, "readchecked %x %lx %u %c", &selector, &address, &count, &extra) == 3 &&
            selector <= 0xffff && count > 0 && count <= 400 && address <= 0xffffffffUL - count)
        {
            PTR386 pointer;
            pointer.selector = static_cast<USHORT>(selector);
            pointer.offset = address;
            BYTE bytes[400];
            if (!ReadMemoryChecked(read, pointer, count, bytes))
                puts("BRIDGE ERROR inconsistent-memory-read");
            else
            {
                printf("BRIDGE DATA ");
                for (unsigned int i = 0; i < count; ++i) printf("%02X", bytes[i]);
                puts("");
            }
            continue;
        }
        if (sscanf(command, "read %x %lx %u %c", &selector, &address, &count, &extra) == 3 &&
            selector <= 0xffff && count > 0 && count <= 400 && address <= 0xffffffffUL - count)
        {
            PTR386 pointer;
            pointer.selector = static_cast<USHORT>(selector);
            pointer.offset = address;
            BYTE bytes[1024] = {0};
            int status = read(&pointer, count, bytes);
            if (status != 0) printf("BRIDGE ERROR memory %d\n", status);
            else
            {
                printf("BRIDGE DATA ");
                for (unsigned int i = 0; i < count; ++i) printf("%02X", bytes[i]);
                puts("");
            }
            continue;
        }
        puts("BRIDGE ERROR invalid-command");
    }
    if (ferror(stdin)) { fputs("Session input failed.\n", stderr); return 1; }
    return 0;
}
