#include <stdio.h>
void target(void){ puts("in target"); }
int main(void){ char s[100]; gets(s); target(); return 0; }
