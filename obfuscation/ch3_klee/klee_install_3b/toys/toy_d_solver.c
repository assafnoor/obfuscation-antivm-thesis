/* I5 extra (d): single path, one hard solver query (64-bit z*(z|1) ^ z>>17, four rounds).
 * Purpose: measure how far KLEE overshoots --max-time when the time is spent inside one query
 * (KLEE checks its halt timer between instructions, not inside a solver call). */
unsigned long strtoul(const char *s, char **e, int b);
int printf(const char *fmt, ...);
void exit(int);
int main(int argc, char **argv) {
  int i;
  if (argc != 2) { printf("Call this program with %i arguments\n", 1); exit(-1); }
  unsigned long z = strtoul(argv[1], 0, 10);
  for (i = 0; i < 4; i++) z = (z * (z | 1UL)) ^ (z >> 17);
  printf("%lu\n", z);
  return 0;
}
