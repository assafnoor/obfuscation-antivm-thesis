/* logger linked into the instrumented program by ao_remove.py: appends "id value" lines to $AO_LOG */
#include <stdio.h>
#include <stdlib.h>
void __ao_log(int id, _Bool v) {
  static FILE *f = 0;
  if (!f) { const char *p = getenv("AO_LOG"); f = fopen(p ? p : "/dev/null", "a"); if (!f) return; setvbuf(f, 0, _IOLBF, 0); }
  fprintf(f, "%d %d\n", id, (int)v);
}
