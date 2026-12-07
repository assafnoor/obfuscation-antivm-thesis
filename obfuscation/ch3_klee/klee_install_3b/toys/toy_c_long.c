/* I5(c): path explosion. 64 input-dependent branches -> 2^64 paths; target is the image of one
 * fixed input, so neither exhaustion nor a lucky hit is plausible within --max-time=60. */
unsigned long strtoul(const char *s, char **e, int b);
int printf(const char *fmt, ...);
void exit(int);
int main(int argc, char **argv) {
  unsigned long h = 1469598103934665603UL; int i;
  if (argc != 2) { printf("Call this program with %i arguments\n", 1); exit(-1); }
  unsigned long x = strtoul(argv[1], 0, 10);
  for (i = 0; i < 64; i++) {
    if ((x >> i) & 1UL) h = (h ^ (unsigned long)i) * 1099511628211UL;
    else                h = (h + 0x9E3779B97F4A7C15UL) ^ (h >> 7);
  }
  printf("%lu\n", h);
  return 0;
}
