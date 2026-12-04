#ifndef ETS_LOADER_VERIFICATION_H
#define ETS_LOADER_VERIFICATION_H

typedef short (__cdecl *EtsMessageControl)(BYTE *, BYTE *, int);

class EtsLoaderVerification
{
    EtsMessageControl transport;
    bool failed;
    bool alternateFill, verifyMemory;
    DWORD verifiedBytes, writtenBytes;

    static WORD Word(const BYTE *p) { WORD value; memcpy(&value, p, 2); return value; }
    static DWORD Dword(const BYTE *p) { DWORD value; memcpy(&value, p, 4); return value; }
    static void PutWord(BYTE *p, WORD value) { memcpy(p, &value, 2); }

    bool Exchange(BYTE *request, BYTE *reply, WORD expected, const BYTE *expectedPayload = NULL)
    {
        memset(reply, alternateFill ? 0xaa : 0x55, 1024);
        alternateFill = !alternateFill;
        if (expectedPayload)
            for (WORD i = 4; i < expected; ++i) reply[i] = static_cast<BYTE>(~expectedPayload[i - 4]);
        return transport(request, reply, 0) == 0 &&
            Word(reply) == expected && Word(reply + 2) == 0;
    }

    bool VerifyBytes(const BYTE *write)
    {
        BYTE request[14], first[1024];
        DWORD count = Dword(write + 10);
        memcpy(request, write, sizeof(request));
        PutWord(request, sizeof(request));
        PutWord(request + 2, 17);
        if (!Exchange(request, first, static_cast<WORD>(4 + count), write + 14) ||
            memcmp(first + 4, write + 14, count))
            return false;
        verifiedBytes += count;
        return true;
    }

    bool VerifyRegisters(const BYTE *write)
    {
        BYTE request[4], first[1024], second[1024];
        PutWord(request, sizeof(request));
        PutWord(request + 2, 15);
        MSB expected, a, b;
        memcpy(&expected, write + 4, sizeof(expected));
        if (!Exchange(request, first, static_cast<WORD>(4 + sizeof(MSB))) ||
            !Exchange(request, second, static_cast<WORD>(4 + sizeof(MSB))))
            return false;
        memcpy(&a, first + 4, sizeof(a));
        memcpy(&b, second + 4, sizeof(b));
        return SameStepContext(expected, a) && SameStepContext(a, b);
    }

    bool VerifyItem(const BYTE *write)
    {
        BYTE request[12], first[1024], second[1024];
        memcpy(request, write, sizeof(request));
        PutWord(request, sizeof(request));
        PutWord(request + 2, 59);
        return Exchange(request, first, 8) && Exchange(request, second, 8) &&
            !memcmp(first + 4, write + 12, 4) && !memcmp(second + 4, write + 12, 4);
    }

public:
    explicit EtsLoaderVerification(EtsMessageControl control, bool memoryChecks = true) :
        transport(control), failed(false), alternateFill(false), verifyMemory(memoryChecks),
        verifiedBytes(0), writtenBytes(0) {}

    bool Failed() const { return failed; }
    DWORD VerifiedBytes() const { return verifiedBytes; }
    DWORD WrittenBytes() const { return writtenBytes; }

    short Message(BYTE *request, BYTE *reply, int wait, const BYTE *expectedRead = NULL)
    {
        if (failed) return -1;
        BYTE saved[1024];
        WORD length = Word(request), command = Word(request + 2), expected = 4;
        bool valid = wait == 0 && length >= 4 && length <= sizeof(saved);
        if (valid)
        {
            memcpy(saved, request, length);
            switch (command)
            {
            case 42: valid = length == 4; break;
            case 15: valid = length == 4; expected = 4 + sizeof(MSB); break;
            case 16: valid = length == 4 + sizeof(MSB); break;
            case 17:
            case 18:
            {
                DWORD count = length >= 14 ? Dword(saved + 10) : 0;
                valid = count >= 1 && count <= 400 && Dword(saved + 4) <= 0x7ffffffUL - count &&
                    (Word(saved + 8) == 0x18 || Word(saved + 8) == 0x20) &&
                    length == (command == 17 ? 14 : 14 + count);
                if (command == 17) expected = static_cast<WORD>(4 + count);
                break;
            }
            case 23:
                valid = length == 8 && Word(saved + 4) == 0x28 && Word(saved + 6) == 1;
                expected = 12;
                break;
            case 59:
            case 60:
            {
                DWORD index = length >= 12 ? Dword(saved + 4) : 0xffffffffUL;
                valid = (index == 2 || index == 3 || index == 5 || index == 6 || index == 7) &&
                    Dword(saved + 8) == 4 && length == (command == 59 ? 12 : 16);
                if (command == 59) expected = 8;
                break;
            }
            default: valid = false; break;
            }
        }
        BYTE response[1024];
        if (!valid || !Exchange(saved, response, expected, command == 17 ? expectedRead : NULL) ||
            (command == 18 && verifyMemory && !VerifyBytes(saved)) ||
            (command == 16 && !VerifyRegisters(saved)) ||
            (command == 60 && !VerifyItem(saved)))
        {
            failed = true;
            fprintf(stderr, "Loader verification failed at command %u; subsequent traffic refused.\n", command);
            return -1;
        }
        if (command == 18)
        {
            DWORD count = Dword(saved + 10);
            writtenBytes += count;
            if (writtenBytes / 262144 != (writtenBytes - count) / 262144)
            {
                printf("ETS DOWNLOAD acknowledged writes: %lu bytes\n", writtenBytes);
                fflush(stdout);
            }
        }
        memcpy(reply, response, expected);
        return 0;
    }
};

#endif
