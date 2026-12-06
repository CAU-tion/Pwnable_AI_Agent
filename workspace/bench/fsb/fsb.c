#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    char flag[64] = {0};
    char buf[128];
    FILE *f = fopen("flag.txt", "r");
    if (!f) { puts("flag.txt missing"); return 1; }
    fgets(flag, sizeof flag, f);
    fclose(f);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("Your name: ");
    if (!fgets(buf, sizeof buf, stdin)) return 0;
    printf("Hello, ");
    printf(buf);
    puts("");
    return 0;
}
