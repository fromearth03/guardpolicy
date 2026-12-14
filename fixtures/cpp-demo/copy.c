#include <string.h>

static int copy_unchecked(const char *input)
{
    char buffer[16];
    strcpy(buffer, input);
    return (unsigned char)buffer[0];
}

static int copy_checked(const char *input)
{
    char buffer[16];
    if (strlen(input) >= sizeof buffer) {
        return -1;
    }
    strcpy(buffer, input);
    return (unsigned char)buffer[0];
}
