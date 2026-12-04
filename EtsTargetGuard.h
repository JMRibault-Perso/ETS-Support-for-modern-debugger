#ifndef ETS_TARGET_GUARD_H
#define ETS_TARGET_GUARD_H

// One lock for all helper copies, ports, transports and Windows sessions.
// Other debuggers do not participate. Windows releases ownership on process exit;
// this is not persistent breakpoint recovery.
static const char *etsTargetMutexName =
    "Global\\PPM.EtsConfigHost.TargetControl.v1";

class EtsTargetGuard
{
    HANDLE mutex;
    bool owned;
    EtsTargetGuard(const EtsTargetGuard &);
    EtsTargetGuard &operator=(const EtsTargetGuard &);
public:
    EtsTargetGuard() : mutex(NULL), owned(false) {}
    ~EtsTargetGuard()
    {
        if (owned) ReleaseMutex(mutex);
        if (mutex) CloseHandle(mutex);
    }
    bool Acquire()
    {
        mutex = CreateMutexA(NULL, FALSE, etsTargetMutexName);
        if (!mutex)
        {
            fprintf(stderr, "Target exclusion mutex creation/open failed: Win32 %lu; refusing target access.\n",
                GetLastError());
            return false;
        }
        DWORD wait = WaitForSingleObject(mutex, 0);
        owned = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        if (wait == WAIT_OBJECT_0) return true;
        if (wait == WAIT_TIMEOUT)
            fputs("Target access refused: another EtsConfigHost owns the target exclusion mutex.\n", stderr);
        else if (wait == WAIT_ABANDONED)
            fputs("Target exclusion mutex was abandoned; refusing target access. Check breakpoint recovery before retrying.\n", stderr);
        else
            fprintf(stderr, "Target exclusion mutex wait failed: Win32 %lu; refusing target access.\n",
                GetLastError());
        return false;
    }
};

static bool EtsPrepareTargetDirectory(bool inspectDownload = false, bool inspectProbe = false,
                                      bool vendorLaunch = false)
{
    WCHAR executable[32768];
    DWORD length = GetModuleFileNameW(NULL, executable, sizeof(executable) / sizeof(WCHAR));
    if (!length || length >= sizeof(executable) / sizeof(WCHAR))
    {
        fputs("Cannot determine native executable directory; refusing target access.\n", stderr);
        return false;
    }
    WCHAR *separator = wcsrchr(executable, L'\\');
    if (!separator)
    {
        fputs("Native executable path has no directory; refusing target access.\n", stderr);
        return false;
    }
    separator[1] = 0;
    HANDLE original = CreateFileW(L".", 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    HANDLE destination = CreateFileW(executable, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    BY_HANDLE_FILE_INFORMATION oldInfo, newInfo;
    bool identified = original != INVALID_HANDLE_VALUE && destination != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(original, &oldInfo) &&
        GetFileInformationByHandle(destination, &newInfo);
    if (original != INVALID_HANDLE_VALUE) CloseHandle(original);
    if (destination != INVALID_HANDLE_VALUE) CloseHandle(destination);
    if (!identified)
    {
        fputs("Cannot identify original/native executable directories; refusing target access.\n", stderr);
        return false;
    }
    bool same = oldInfo.dwVolumeSerialNumber == newInfo.dwVolumeSerialNumber &&
        oldInfo.nFileIndexHigh == newInfo.nFileIndexHigh &&
        oldInfo.nFileIndexLow == newInfo.nFileIndexLow;
    if (!same)
    {
        DWORD attributes = GetFileAttributesW(L"EtsPendingBreakpoint.bin");
        DWORD error = GetLastError();
        if ((!vendorLaunch && attributes != 0xffffffffUL) ||
            (attributes == 0xffffffffUL && error != ERROR_FILE_NOT_FOUND))
        {
            fprintf(stderr, "Refusing to change working directory: original cwd EtsPendingBreakpoint.bin exists or cannot be checked (Win32 %lu). Journal left untouched; no target access.\n",
                attributes != 0xffffffffUL ? ERROR_ALREADY_EXISTS : error);
            return false;
        }
        attributes = GetFileAttributesW(L"EtsPendingDownload.bin");
        error = GetLastError();
        if (attributes != 0xffffffffUL || error != ERROR_FILE_NOT_FOUND)
        {
            fputs("Pending or uncheckable download record in original directory; refusing target access.\n", stderr);
            return false;
        }
        attributes = GetFileAttributesW(L"EtsPendingDownloadProbe.bin");
        error = GetLastError();
        if (attributes != 0xffffffffUL || error != ERROR_FILE_NOT_FOUND)
        {
            fputs("Pending or uncheckable download probe journal in original directory; refusing target access.\n", stderr);
            return false;
        }
    }
    if (!SetCurrentDirectoryW(executable))
    {
        fprintf(stderr, "Cannot use native executable directory: Win32 %lu; refusing target access.\n",
            GetLastError());
        return false;
    }
    fwprintf(stderr, L"Target breakpoint journal directory: %s\n", executable);
    DWORD probeAttributes = GetFileAttributesW(L"EtsPendingDownloadProbe.bin");
    DWORD probeError = GetLastError();
    if ((probeAttributes != 0xffffffffUL && (!inspectProbe || (probeAttributes & FILE_ATTRIBUTE_DIRECTORY))) ||
        (probeAttributes == 0xffffffffUL && probeError != ERROR_FILE_NOT_FOUND))
    {
        fputs("Pending or uncheckable download probe journal; target state is unconfirmed. Refusing target access.\n", stderr);
        return false;
    }
    if (probeAttributes != 0xffffffffUL)
        fputs("Pending probe journal retained; permitting only record-bound read-only inspection.\n", stderr);
    DWORD downloadAttributes = GetFileAttributesW(L"EtsPendingDownload.bin");
    DWORD downloadError = GetLastError();
    if (!inspectDownload && !vendorLaunch &&
        (downloadAttributes != 0xffffffffUL || downloadError != ERROR_FILE_NOT_FOUND))
    {
        fputs("Pending or uncheckable download record; target state is unconfirmed. Refusing target access.\n", stderr);
        return false;
    }
    if (vendorLaunch && downloadAttributes != 0xffffffffUL)
        fputs("Existing download record retained; vendor launch will determine target readiness.\n", stderr);
    if (vendorLaunch && downloadAttributes == 0xffffffffUL && downloadError != ERROR_FILE_NOT_FOUND)
    {
        fputs("Cannot check existing download record.\n", stderr);
        return false;
    }
    DWORD attributes = GetFileAttributesW(L"EtsPendingBreakpoint.bin");
    if (attributes != 0xffffffffUL)
        fputs("Existing EtsPendingBreakpoint.bin is present in the native executable directory; left untouched for recovery.\n", stderr);
    else if (GetLastError() != ERROR_FILE_NOT_FOUND)
    {
        fputs("Cannot check native executable directory breakpoint journal; refusing target access.\n", stderr);
        return false;
    }
    return true;
}

#endif
