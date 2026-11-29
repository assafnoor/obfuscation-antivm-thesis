/* I7 workload: memory stress. Every taken branch allocates and touches 1 MiB that the state keeps,
 * so the summed state memory grows quickly and KLEE's --max-memory cap is reached within the run. */
unsigned long strtoul(const char *s, char **e, int b);
int printf(const char *fmt, ...);
void exit(int);
void *malloc(unsigned long);
int main(int argc, char **argv) {
  unsigned long acc = 0, x; int i, j;
  if (argc != 2) { printf("Call this program with %i arguments\n", 1); exit(-1); }
  x = strtoul(argv[1], 0, 10);
  for (i = 0; i < 48; i++) {
    if ((x >> i) & 1UL) {
      char *p = (char *)malloc(1UL << 20);
      for (j = 0; j < (1 << 20); j += 4096) p[j] = (char)i;
      acc += (unsigned long)p[4096 * (i % 256)];
    } else {
      acc ^= (unsigned long)i;
    }
  }
  printf("%lu\n", acc);
  return 0;
}
