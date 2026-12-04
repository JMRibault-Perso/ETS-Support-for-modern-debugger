#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "EtsTargetGuard.h"

static void Require(bool condition, const char *message)
{
    if (!condition)
    {
        fprintf(stderr, "FAIL: %s\n", message);
        ExitProcess(1);
    }
}

static PROCESS_INFORMATION Start(const char *executable, const char *arguments,
                                 const char *directory, HANDLE output)
{
    char command[4096];
    sprintf(command, "\"%s\" %s", executable, arguments);
    STARTUPINFOA startup;
    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    if (output)
    {
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = output;
        startup.hStdError = output;
        startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    }
    PROCESS_INFORMATION process;
    ZeroMemory(&process, sizeof(process));
    Require(CreateProcessA(NULL, command, NULL, NULL, output != NULL, 0,
        NULL, directory, &startup, &process) != FALSE, "CreateProcess");
    CloseHandle(process.hThread);
    process.hThread = NULL;
    return process;
}

static void Run(const char *executable, const char *arguments, const char *directory,
                DWORD expected, const char *diagnostic)
{
    SECURITY_ATTRIBUTES security = {sizeof(security), NULL, TRUE};
    HANDLE readPipe, writePipe;
    Require(CreatePipe(&readPipe, &writePipe, &security, 65536) != FALSE, "CreatePipe");
    Require(SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0) != FALSE, "pipe inheritance");
    PROCESS_INFORMATION process = Start(executable, arguments, directory, writePipe);
    CloseHandle(writePipe);
    DWORD wait = WaitForSingleObject(process.hProcess, 5000);
    if (wait != WAIT_OBJECT_0)
    {
        TerminateProcess(process.hProcess, 99);
        WaitForSingleObject(process.hProcess, 5000);
    }
    DWORD code = 99;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hProcess);
    char text[32768];
    DWORD length = 0, received = 0;
    while (length < sizeof(text) - 1 &&
        ReadFile(readPipe, text + length, sizeof(text) - 1 - length, &received, NULL) && received)
        length += received;
    text[length] = 0;
    CloseHandle(readPipe);
    if (wait != WAIT_OBJECT_0 || code != expected || !strstr(text, diagnostic))
    {
        fprintf(stderr, "Command: %s %s\nExit: %lu\n%s\n", executable, arguments, code, text);
        Require(false, "subprocess exit/diagnostic (must complete in five seconds)");
    }
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--directory"))
    {
        EtsTargetGuard guard;
        if (!guard.Acquire() || !EtsPrepareTargetDirectory()) return 1;
        char executable[MAX_PATH], current[MAX_PATH];
        Require(GetModuleFileNameA(NULL, executable, sizeof(executable)) != 0, "module path");
        char *slash = strrchr(executable, '\\');
        Require(slash != NULL, "module separator");
        *slash = 0;
        Require(GetCurrentDirectoryA(sizeof(current), current) != 0, "current directory");
        Require(!lstrcmpiA(current, executable), "cwd must be native executable directory");
        puts("DIRECTORY_OK");
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--hold"))
    {
        EtsTargetGuard guard;
        if (!guard.Acquire()) return 1;
        HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        Require(ready != NULL && SetEvent(ready), "holder readiness");
        CloseHandle(ready);
        Sleep(15000);
        return 0;
    }
    Require(argc == 2, "expected production helper path");
    char self[MAX_PATH], root[MAX_PATH], caller[MAX_PATH];
    Require(GetModuleFileNameA(NULL, self, sizeof(self)) != 0, "fixture path");
    Require(GetCurrentDirectoryA(sizeof(root), root) != 0, "fixture cwd");
    sprintf(caller, "%s\\caller", root);
    Require(CreateDirectoryA(caller, NULL) != FALSE, "create fresh caller directory");
    const char *modes[] = {"session-com1", "session-com2", "session-com3", "session-com4",
        "session-lpt1", "session-lpt2", "session-lpt3", "monitor-com4", "monitor-state-com4"};
    {
        EtsTargetGuard guard;
        Require(guard.Acquire(), "initial mutex acquisition");
        for (int i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
            Run(argv[1], modes[i], caller, 1, "another EtsConfigHost owns");
        Run(self, "--directory", caller, 1, "another EtsConfigHost owns");
        Run(argv[1], "inspect", caller, 0, "Obtained typed ICommands");
        Run(argv[1], "probe-com4", caller, 0, "no monitor initialization or connection");
        Run(argv[1], "probe-lpt1", caller, 0, "no monitor initialization or connection");
    }
    Run(self, "--directory", caller, 0, "DIRECTORY_OK");
    Run(argv[1], "monitor-com4", caller, 90, "OFFLINE TEST: target backend entry blocked");

    char journal[MAX_PATH];
    sprintf(journal, "%s\\EtsPendingBreakpoint.bin", caller);
    HANDLE file = CreateFileA(journal, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    Require(file != INVALID_HANDLE_VALUE, "create fresh caller journal");
    DWORD written = 0;
    Require(WriteFile(file, "sentinel", 8, &written, NULL) && written == 8, "write sentinel");
    CloseHandle(file);
    for (int i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
        Run(argv[1], modes[i], caller, 1, "original cwd EtsPendingBreakpoint.bin exists");
    Run(self, "--directory", caller, 1, "original cwd EtsPendingBreakpoint.bin exists");
    file = CreateFileA(journal, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    Require(file != INVALID_HANDLE_VALUE, "caller journal preserved");
    char sentinel[8];
    DWORD received = 0;
    Require(ReadFile(file, sentinel, 8, &received, NULL) && received == 8 &&
        !memcmp(sentinel, "sentinel", 8) && GetFileSize(file, NULL) == 8, "journal bytes preserved");
    CloseHandle(file);
    Require(DeleteFileA(journal) != FALSE, "remove only fixture-created caller journal");

    file = CreateFileA("EtsPendingBreakpoint.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    Require(file != INVALID_HANDLE_VALUE, "create fresh executable-directory journal");
    CloseHandle(file);
    Run(self, "--directory", caller, 0, "Existing EtsPendingBreakpoint.bin is present");
    Run(self, "--directory", root, 0, "Existing EtsPendingBreakpoint.bin is present");
    Require(GetFileAttributesA("EtsPendingBreakpoint.bin") != 0xffffffffUL, "destination journal preserved");
    Require(DeleteFileA("EtsPendingBreakpoint.bin") != FALSE, "remove only fixture-created destination journal");

    sprintf(journal, "%s\\EtsPendingDownload.bin", caller);
    file = CreateFileA(journal, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    Require(file != INVALID_HANDLE_VALUE, "create fresh caller download record");
    CloseHandle(file);
    for (int d = 0; d < sizeof(modes) / sizeof(modes[0]); ++d)
        Run(argv[1], modes[d], caller, 1, "download record in original directory");
    Require(DeleteFileA(journal) != FALSE, "remove only fixture-created caller download record");
    file = CreateFileA("EtsPendingDownload.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    Require(file != INVALID_HANDLE_VALUE, "create fresh executable-directory download record");
    CloseHandle(file);
    Run(self, "--directory", caller, 1, "download record; target state is unconfirmed");
    Run(self, "--directory", root, 1, "download record; target state is unconfirmed");
    Require(DeleteFileA("EtsPendingDownload.bin") != FALSE, "remove only fixture-created download record");

    sprintf(journal, "%s\\EtsPendingDownloadProbe.bin", caller);
    file = CreateFileA(journal, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    Require(file != INVALID_HANDLE_VALUE, "create fresh caller probe journal");
    CloseHandle(file);
    Run(argv[1], "monitor-com4", caller, 1, "probe journal in original directory");
    Require(DeleteFileA(journal) != FALSE, "remove only fixture-created caller probe journal");
    Require(CreateDirectoryA("EtsPendingDownloadProbe.bin", NULL) != FALSE, "create probe journal directory collision");
    Run(self, "--directory", caller, 1, "probe journal; target state is unconfirmed");
    Run(self, "--directory", root, 1, "probe journal; target state is unconfirmed");
    Require(RemoveDirectoryA("EtsPendingDownloadProbe.bin") != FALSE, "remove empty fixture journal collision");

    HANDLE collision = CreateEventA(NULL, TRUE, FALSE, etsTargetMutexName);
    Require(collision != NULL, "create wrong-object-type collision");
    Run(argv[1], "monitor-com4", caller, 1, "mutex creation/open failed");
    CloseHandle(collision);
    Run(self, "--directory", caller, 0, "DIRECTORY_OK");

    char eventName[128], arguments[256];
    sprintf(eventName, "Local\\EtsTargetGuardTest-%lu", GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, eventName);
    Require(ready != NULL, "create readiness event");
    sprintf(arguments, "--hold %s", eventName);
    PROCESS_INFORMATION holder = Start(self, arguments, caller, NULL);
    DWORD readyWait = WaitForSingleObject(ready, 5000);
    HANDLE retained = CreateMutexA(NULL, FALSE, etsTargetMutexName);
    Require(TerminateProcess(holder.hProcess, 99) != FALSE, "terminate only fixture holder");
    Require(WaitForSingleObject(holder.hProcess, 5000) == WAIT_OBJECT_0, "holder exit");
    CloseHandle(holder.hProcess);
    CloseHandle(ready);
    Require(readyWait == WAIT_OBJECT_0 && retained != NULL, "holder acquired mutex");
    Run(self, "--directory", caller, 1, "mutex was abandoned");
    Run(self, "--directory", caller, 0, "DIRECTORY_OK");
    CloseHandle(retained);
    Require(RemoveDirectoryA(caller) != FALSE, "remove empty fixture caller directory");
    puts("PASS: offline cross-process target exclusion and journal directory tests.");
    return 0;
}
