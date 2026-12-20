// Native Linux caller for a self-authored Windows x64 calculation probe.
#include <stdio.h>

extern __attribute__((ms_abi)) unsigned entry(void);

int main(void)
{
    unsigned actual = entry();
    if (actual != WIN64_EXPECTED) {
        fprintf(stderr, "Native calculation returned %u, expected %u\n",
                actual, (unsigned)WIN64_EXPECTED);
        return 1;
    }
    return 0;
}
