/* gcc_compat.h -- PREREG_3.3 Т3.1 (23 Nov 2026): lets clang-18 parse Coreutils/SQLite files that Tigress/CIL
   wrote from glibc headers preprocessed by gcc 15.2.  Only names that clang-18 does not know in C:
   the _FloatN/_FloatNx types of the libm/strtod declarations, and the gcc-only __builtin_va_arg_pack*()
   used inside glibc's always_inline fortify wrappers.  Applied identically to the obfuscated and the
   pass-through (NONE) files of the real layers; the synthetic layer compiles without it and does not get it. */
#define _Float128 __float128
#define _Float64x long double
#define _Float32x double
#define _Float64 double
#define _Float32 float
#define __builtin_va_arg_pack() 0
#define __builtin_va_arg_pack_len() 0
/* gcc >= 14 type-generic C23 <stdbit.h> builtins (only in Coreutils factor, e.g. factor_using_division):
   mapped to clang's clz/ctz of the operand's width, one intrinsic call as gcc emits.  These files are only
   compiled for detection features, never executed (no removal on the real layers, PREREG §9), so the
   result for a zero operand does not matter. */
#define __builtin_stdc_leading_zeros(x) _Generic((x), unsigned int: __builtin_clz(x), unsigned long: __builtin_clzl(x), default: __builtin_clzll(x))
#define __builtin_stdc_trailing_zeros(x) _Generic((x), unsigned int: __builtin_ctz(x), unsigned long: __builtin_ctzl(x), default: __builtin_ctzll(x))
