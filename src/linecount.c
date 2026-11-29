#include <stdio.h>

/* Count newline characters, like wc -l. */
int main(void)
{
    unsigned long long lines = 0;
    int ch;

    while ((ch = getchar()) != EOF) {
        if (ch == '\n') {
            ++lines;
        }
    }
    if (ferror(stdin)) {
        perror("stdin");
        return 1;
    }
    if (printf("%llu\n", lines) < 0 || fflush(stdout) == EOF) {
        perror("stdout");
        return 1;
    }
    return 0;
}
