/* I5(b): 8-bit effective input, unreachable target (TARGET=1000 > 255).
 * 2^8 = 256 feasible paths; KLEE must finish exploring them by itself without an assertion failure. */
unsigned long strtoul(const char *s, char **e, int b);
int printf(const char *fmt, ...);
void exit(int);
int main(int argc, char **argv) {
  unsigned long acc = 0; int i;
  if (argc != 2) { printf("Call this program with %i arguments\n", 1); exit(-1); }
  unsigned char c = (unsigned char)strtoul(argv[1], 0, 10);
  for (i = 0; i < 8; i++)
    if ((c >> i) & 1) acc += (1UL << i);     /* acc == c, in [0,255] */
  printf("%lu\n", acc);
  return 0;
}
