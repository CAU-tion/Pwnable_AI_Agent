#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
void win(void){ char buf[128]; FILE*f=fopen("flag.txt","r"); if(!f){puts("no flag file");exit(1);} fgets(buf,sizeof buf,f); printf("%s",buf); fflush(stdout); exit(0);}
void vuln(void){ char buf[40]; puts("Input:"); fflush(stdout); read(0, buf, 0x100); }
int main(void){ setvbuf(stdout,NULL,_IONBF,0); vuln(); puts("bye"); return 0; }
