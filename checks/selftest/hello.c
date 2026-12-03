#include <stdio.h>
#include <string.h>
int main(int argc, char **argv){
    char buf[32];
    if (argc > 1) strncpy(buf, argv[1], sizeof(buf)-1); else buf[0] = 0;
    puts(buf);
    return 0;
}
