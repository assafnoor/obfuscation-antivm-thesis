/* I5(a): solvable. Same I/O shape as RandomFuns main: strtoul(argv[1]) -> f -> printf("%lu\n"). */
unsigned long strtoul(const char *s, char **e, int b);
int printf(const char *fmt, ...);
void exit(int);
static void f(unsigned long in[1], unsigned long out[1]) {
  unsigned long s = in[0] ^ 0x5DEECE66DUL;
  if (s & 8UL) s = s * 3UL + 11UL; else s = s + 0x1234UL;
  out[0] = s;
}
int main(int argc, char **argv) {
  unsigned long in[1], out[1];
  if (argc != 2) { printf("Call this program with %i arguments\n", 1); exit(-1); }
  in[0] = strtoul(argv[1], 0, 10);
  f(in, out);
  printf("%lu\n", out[0]);
  return 0;
}
