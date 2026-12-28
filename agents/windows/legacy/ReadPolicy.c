/* SOC, Windows XP x86. Only machine-wide local policy is read.
 * Static buffers and documented Win32 functions avoid a runtime dependency
 * on recent CRT builds. There are no input arguments, network hosts or setters.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <lm.h>

static char line[96];
static DWORD used;

static void append_number(DWORD value, char delimiter)
{
    DWORD divisor = 1000000000U;
    while (value < divisor && divisor > 1) divisor /= 10;
    do {
        line[used++] = (char)('0' + (value / divisor) % 10U);
        divisor /= 10;
    } while (divisor);
    line[used++] = delimiter;
}

__declspec(noreturn) void __cdecl entry(void)
{
    LPBYTE block = NULL;
    DWORD count = 0;
    NET_API_STATUS code = NetUserModalsGet(NULL, 0, &block);
    if (code != NERR_Success || block == NULL) {
        if (block) NetApiBufferFree(block);
        ExitProcess(2);
    }
    const USER_MODALS_INFO_0 *policy = (const USER_MODALS_INFO_0 *)block;
    /* Version, maximum seconds (TIMEQ_FOREVER included), minimum seconds,
       minimum length and password history length. Never enumerate user data. */
    append_number(1, ' ');
    append_number(policy->usrmod0_max_passwd_age, ' ');
    append_number(policy->usrmod0_min_passwd_age, ' ');
    append_number(policy->usrmod0_min_passwd_len, ' ');
    append_number(policy->usrmod0_password_hist_len, '\r');
    line[used++] = '\n';
    NetApiBufferFree(block);
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, used, &count, NULL) || count != used) ExitProcess(3);
    ExitProcess(0);
}
