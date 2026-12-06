/* Test challenge: returns to a function that spawns /bin/sh (needs a shell command). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void give_shell(void){ system("/bin/sh"); }
void vuln(void){ char buf[32]; puts("Name?"); fflush(stdout); read(0, buf, 0x100); }
int main(void){ setvbuf(stdout,NULL,_IONBF,0); vuln(); return 0; }
