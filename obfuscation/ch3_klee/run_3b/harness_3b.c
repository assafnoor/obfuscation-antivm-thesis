/* harness_3b.c — PREREG_3.2b §5 harness, linked with each sample at bitcode level.
 * TARGET is passed as -DTARGET=<value>UL.  The sample file itself is not modified.
 *
 * Differences from the text in PREREG_3.2b §5 (proposed as a dated amendment, see README):
 *   (1) printf checks that the format is exactly "%lu\n" before reading the vararg.
 *       Any other format terminates the state via klee_report_error (error type
 *       ReportError, file *.harness.err), so it can never be confused with the
 *       success signal (error type Assert).  In samples the only other printf is
 *       the argc!=2 branch, which is unreachable because KLEE is run with one argument.
 *   (2) A call counter for strtoul/printf is kept; a second printf call is reported
 *       the same way (main prints output[0] exactly once in every sample).
 * Semantics on the expected path are identical to the PREREG text.
 */
#include <stdarg.h>
#include "klee/klee.h"

#ifndef TARGET
#error "compile with -DTARGET=<value>UL"
#endif

static unsigned long x_sym;
static int made = 0;
static int printf_calls = 0;

static unsigned long sym_input(void) {
  if (!made) { klee_make_symbolic(&x_sym, sizeof x_sym, "x"); made = 1; }
  return x_sym;
}

unsigned long __isoc23_strtoul(const char *s, char **e, int b) { (void)s; (void)e; (void)b; return sym_input(); }
unsigned long strtoul(const char *s, char **e, int b)          { (void)s; (void)e; (void)b; return sym_input(); }

static int is_lu_newline(const char *f) {
  return f && f[0] == '%' && f[1] == 'l' && f[2] == 'u' && f[3] == '\n' && f[4] == '\0';
}

int printf(const char *fmt, ...) {
  if (!is_lu_newline(fmt))
    klee_report_error(__FILE__, __LINE__, "harness: unexpected printf format", "harness.err");
  if (++printf_calls > 1)
    klee_report_error(__FILE__, __LINE__, "harness: printf called more than once", "harness.err");
  va_list ap; va_start(ap, fmt); unsigned long v = va_arg(ap, unsigned long); va_end(ap);
  klee_assert(v != TARGET);            /* assertion failure == input found */
  return 0;
}
