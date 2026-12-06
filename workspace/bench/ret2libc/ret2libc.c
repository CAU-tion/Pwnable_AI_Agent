#include <stdio.h>
#include <unistd.h>
void gadgets(void) { __asm__("pop %rdi; ret"); }
void vuln(void) {
    char buf[64];
    puts("Say something:");
    read(0, buf, 0x200);
}
int main(void) {
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    puts("bye");
    return 0;
}
