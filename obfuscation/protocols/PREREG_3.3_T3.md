# PREREG_3.3 — §13: التعديل المؤرّخ Т3 (تقني، بعد التجميد وقبل أي تحليل)

**التاريخ:** 23 نوفمبر 2026، 12:20 (موسكو). **الحالة:** معتمد بتفويض نور. يُقرأ كـ**§13 من `PREREG_3.3.md`** بعد Т2 (`PREREG_3.3_T2.md`، §12).

**لماذا بعد التجميد:** بنود Т3 لم تكن قابلة للكتابة قبل فتح أرشيفات الإصدار، لأنها تتعلق ببنية ملفاتها. **لا شيء منها يغيّر طريقة أو ميزة أو معاملاً أو اختباراً مجمَّداً.** كل الأدوات المجمّدة في Т2.13 باقية ببصماتها.

**ما فُتح وما رُئي حتى كتابة هذا الملف:**
- فُتحت أرشيفات الإصدار الثلاثة وملفات metadata.
- **فُحصت:** البصمات، وMANIFEST، وأعمدة INDEX، وعدد الصفوف والحالات، ورسائل الترجمة، ورمز خروج `irfeat`.
- **لم تُقرأ أي قيمة ميزة** لأي عينة من pilot أو confirm أو Coreutils أو SQLite.
- تشغيلات الاختبار المحلية للحزمة (70 ثم 20 صفاً لكل طبقة) حُسبت ميزاتها في مجلد مؤقت ثم حُذفت بلا قراءة.

---

## Т3.1 طبقة توافق الترجمة للطبقتين الحقيقيتين (`gcc_compat.h`)

**[واقعة]** أمر IR المجمَّد (Т2.2، `build_features.py`) يفشل على كل ملفات Coreutils وSQLite، المعتّمة وpass-through:
- كتب Tigress/CIL هذه الملفات من ترويسات glibc بعد معالجتها بـgcc 15.2. فيها أسماء لا يعرفها clang-18 في C:
  - الأنواع `_Float128` و`_Float64x` و`_Float32x` و`_Float64` و`_Float32` (تصاريح libm وstrtod)؛
  - `__builtin_va_arg_pack()` و`__builtin_va_arg_pack_len()` داخل أغلفة fortify في glibc؛
  - `__builtin_stdc_leading_zeros` و`__builtin_stdc_trailing_zeros` (C23 `<stdbit.h>`، gcc ≥ 14). في Coreutils `factor` فقط، ومنها الدالة الهدف `factor_using_division`.
- **على الملفات الثمانية لـpass-through Coreutils:** كلها فشلت. **وعلى SQLite:** فشل بـ`_Float128`.
- **الطبقة الاصطناعية تُترجم بلا مشكلة** (العرض 222/222، وpilot/confirm في الاختبار المحلي). لا تأخذ هذه الطبقة.

**[قاعدة]** كل ملف من الطبقتين الحقيقيتين يُترجم عبر غلاف من سطرين:

```c
#include ".../glue/gcc_compat.h"
#include ".../obfuscated.c"      /* أو passthrough.c لصف NONE */
```

- **`gcc_compat.h`:**
  - يعرّف الأنواع الخمسة بأنواع clang المكافئة (`__float128`، و`long double`، و`double`، و`float`)؛
  - يعرّف `__builtin_va_arg_pack*()` بـ`0`؛
  - يعرّف `__builtin_stdc_*_zeros(x)` بـ`__builtin_clz/ctz` لعرض المعامل (`_Generic`).
- **يُطبَّق بالتساوي على العينات المعتّمة وعلى صفوف NONE** من الطبقتين، فلا يصنع فرقاً بين الصنفين.
- **أمر clang نفسه لم يتغيّر**، و`build_features.py` لم يتغيّر.

**ما فُحص [واقعة]** (ترجمة + إيجاد الدالة الهدف بـ`irfeat`، رمز الخروج فقط):
- Coreutils: 816/816 عينة معتّمة.
- SQLite: 30/30 عينة (عينتان من كل سيناريو، `random.Random(1)`).
- pass-through: 116/116 دالة (56 Coreutils + 60 SQLite).

**الأثر على IR الدالة الهدف [واقعة + تفسير]:**
- **[واقعة]** في `factor_using_division` يصير كل استعمال لـ`__builtin_stdc_trailing_zeros` استدعاءً واحداً لـ`llvm.cttz.i64`.
  - **[تفسير]** هذا قريب مما يولّده gcc للدالة المدمجة: عدّ أصفار واحد.
  - **[حدّ]** القيمة عند المعامل صفر قد تختلف. لا أثر لها، لأن ملفات الطبقتين الحقيقيتين تُترجم للميزات فقط ولا تُنفَّذ (PREREG §9: لا إزالة عليهما).
- **[واقعة]** أغلفة fortify لا تُدمج في الدوال: في IR `cut` بقي `error` استدعاءً عادياً (17 استدعاء، و0 لـ`__error_alias`). فتعريف `__builtin_va_arg_pack()` يمسّ جسم الغلاف فقط.
- باقي التعريفات تمسّ التصاريح فقط.

## Т3.2 البيانات: الملفات والتسميات والوحدات

**الأرشيفات** (البصمات = ملفات `.sha256` = `summary.json`؛ و`sha256sum -c MANIFEST.sha256` داخل كل أرشيف: OK):

| الأرشيف | sha256 |
|---|---|
| `dobf-outputs-synthetic-1.0.0.tar.zst` | `2890adff43c73c8d09c0c4ed232e517975c57e156ba2f114fbcabd821fbc4ab3` |
| `dobf-outputs-coreutils-1.0.0.tar.zst` | `fa19390c22c43cc008eceafddc3dd83ec37e39db07c54aea7409ebe41906869b` |
| `dobf-outputs-sqlite-1.0.0.tar.zst` | `46cfd5511154b3fdb10cc4109b90bf81035d7d8c10b29409bab622ca9bf18a4e` |

**العينات** (من `INDEX.csv`؛ فقط `status = ok`):

| الطبقة | العينات | الوحدات | صفوف NONE | المجموع |
|---|---|---|---|---|
| pilot | 5,280 (33 وصفة × 160) | 160 أصلاً | 160 | 5,440 |
| confirm | 5,940 (33 × 180) | 180 أصلاً | 180 | 6,120 |
| Coreutils | 816 من 840 (24 `tigress_error`) | 56 دالة | 56 | 872 |
| SQLite | 682 من 900 (216 `tigress_error`، و2 `equivalence_failure`) | 60 دالة | 60 | 742 |

- **[واقعة]** الأعداد مطابقة لـPREREG §4: 816 عينة على 56 دالة، و682 على 60 دالة.
- **عينتا `equivalence_failure` في SQLite** فيهما `obfuscated.c`، لكنهما تُستبعدان: عيّنة لا تحفظ السلوك ليست مثالاً صالحاً للتحويل.

**التسميات:**
- من `scenario_id` في INDEX عبر `labels33.py` المجمَّد. أسماء الإصدار (`AO1-F`، و`F-AO4`، و`SP_top`…) موجودة أصلاً في جدوله.
- **[واقعة]** فحص تقاطعي مع `meta.json` (`ground_truth.obfuscated_functions[0].transforms` و`obfuscation.scenario_id` و`source_ref.source_id`): pilot + confirm **11,220/11,220** متطابقة.

**الوحدات:**
- الاصطناعية: الأصل (بادئة `run_dir`، مثل `s09_seed21_b1`).
- Coreutils: `برنامج:دالة`.
- SQLite: `sqlite3:دالة`.

**صفوف NONE:** pass-through من `pt_33.tgz` (Т2.1)، صف واحد لكل وحدة:
- `synthetic/<origin>/passthrough.c`؛
- `coreutils/<program>/passthrough.c`؛
- `sqlite/sqlite3/passthrough.c`.

**عمود `level`:** من `complexity.level` في `meta.json` (وصفي فقط، للتقسيم حسب C/S). في 0 عيّنة معتّمة مفقود. صفوف NONE: `NA`.

## Т3.3 سكريبتات الربط (بصمات قبل أول تشغيل على Kali)

| الملف | sha256 |
|---|---|
| `glue/make_manifests_33.py` | `082719e1500d5a59b9a72e8be41a9c2756b736fe7220b014bdd4535fe1e3cfd4` |
| `glue/run_features_33.py` | `3e445b0d7f64a854feed2d8afc6106c23f16c61ce78068a5aca64b3b23ea8043` |
| `glue/gcc_compat.h` | `ff4a36752f3df43989c1a8b334f80a56e5c092518f242ee7023bc9bd2e54ae9a` |
| `run_features_33.sh` | `082caccdeeafc993361cfb319e5845dc6e8120b9f1283fcdaa42cc61a61aaa76` |
| `README_features_33.md` | `2913503c32655de21441af093a160acebc5f0eeff2784c2c3eb895014d2ee93b` |
| `manifests/features_pilot.tsv` | `75cd0c7102dc7858311fae722af2ae8a8a60b5f149cad13a84eed47b0db95423` |
| `manifests/features_confirm.tsv` | `82835b0c91349924508953f6668247a7f82ab567a15e35ab8ab12db1a180f61b` |
| `manifests/features_coreutils.tsv` | `b844a8d14d70f0d822bc452f99295839347cc67adbad5edae5ccdc06b9b71021` |
| `manifests/features_sqlite.tsv` | `3b1d094ba4de16b80fb3acb3545fea7942137b02971528c83b7314b3f3344120` |
| `manifests/wrap_coreutils.tsv` | `41e1e76b1ab83e183847710f9d2fab745c698d14d9265cc8efaae93250c4a13c` |
| `manifests/wrap_sqlite.tsv` | `d62fa24bce5bebd61f98ed589034423a5cbc471137626d110983d2399cc91073` |
| **الحزمة `features_33_kali.zip`** | `6fba05e71a2121acb89fb2f216672b7c7ebeb90d8bc16da857a98ef0dc399631` |

- `run_features_33.py` يرفض العمل إن تغيّرت بصمة `irfeat.cpp` أو `build_features.py` أو `labels33.py` عن Т2.13، أو بصمة أي أرشيف.
- **SQLite:** يُفك على دفعات من 60 صفاً ويُحذف بعد كل دفعة، لأن الأرشيف مفكوكاً 6.7 GB.
- **الحكم `PASS`:** كل صفوف الطبقات الأربع (13,174) لها ميزات.

---

## Т3.4 الخطوة 7: سكريبتات الإزالة وملفاتها (إضافة مؤرّخة، 23 نوفمبر 2026، 18:45)

**مكتوبة بعد التنبؤ على confirm وحساب H12/H13 (dev log §17)، وقبل أي تشغيل للإزالة على confirm أو pilot.** نتائج الكشف تدخل الإزالة فقط كتسميات ذراع pred، كما في التصميم. لا تغيّر أي أداة مجمّدة. التسميات المتنبَّأ بها تأتي من النموذج المجمَّد:
- `model_pilot.pkl` = `38770a00e0e8edab6e0e5ef3c409cff2a1f0cf4166e281c6e64a48487ddc2a52`. سُجّلت بصمته قبل أي تنبؤ، وإعادة التدريب أعطت البصمة نفسها.
- `pred_confirm.csv` = `73282693d7fa090ac3f32b3a36f08dfa0d0fc5530f8d061c20c7c5fe309a4d7d`.

**الملفات** (الحزمة `removal_runs_33.zip` = `e3167c1be2450582e923cec9d87791191b3ad9c29f8d98f54d32a97099bc7af0`):

| الملف | sha256 |
|---|---|
| `run_removal_33.sh` | `5656f7a25fa9a0dd0b8f3d721980e00032b4641e748729ae98345b1644b6747d` |
| `manifests/make_removal_manifests_33.py` | `02a5301f8e04c1dd127cab7ecb4fdc5e3e7f174f0cc021bcb37969a71110e3a1` |
| `manifests/removal_confirm.tsv` (5,940) | `43882990feca118f07041e799c57ac3b280349232e7c26ad285a1f44b425e279` |
| `manifests/removal_pilot.tsv` (5,280) | `7448b3c57d88422169eef420680c64fa00076e43be87cf027bd0ac851b037a2f` |
| `manifests/removal_stability.tsv` (360) | `e058ec1b9d4ad358c3c8e69bdf534a135fa90af77359e62c4191af73455c5427` |
| `manifests/stability_origins.txt` | `6de426a47563576dea6380ef63a2d27746e42eb2d61569fa9e98f8f0858319f7` |
| `README_removal_runs_33.md` | `71e77d6d81520f2bc48389082206d0a55ab280c03a84dec2c60ae326333221da` |
| `FREEZE_33.sha256` (نسخة Т2.13) | `f8f6cd8cbcdafa838fadb5387ecfca9ccb665887b36750161b2e8b41590869ab` |

**القواعد كما في Т2.11–Т2.12:**
- **confirm:** الأذرع pred وoracle وO2.
- **pilot:** oracle وO2.
- **الثبات:** pred مرة ثانية، ولا يبدأ قبل اكتمال الـ5,940 عينة من confirm.
- **`orig_c`** (م1) = `sources/<source_id>/gen.c` من الإصدار. **`pt_c`** = pass-through من `pt_33.tgz`.

**مجموعة الثبات** (`random.Random(20261123).sample(sorted(origins), 30)`): s02_seed10_b1، s02_seed18_b1، s02_seed18_b3، s02_seed23_b3، s02_seed9_b3، s03_seed16_b3، s03_seed19_b3، s03_seed22_b3، s04_seed15_b1، s05_seed20_b3، s05_seed23_b1، s06_seed13_b3، s07_seed8_b1، s08_seed23_b1، s09_seed13_b3، s11_seed11_b1، s11_seed9_b3، s13_seed18_b1، s13_seed8_b3، s15_seed16_b3، s16_seed17_b1، s16_seed17_b3، x1_seed12_b1، x1_seed23_b3، x2_seed16_b3، x2_seed17_b1، x2_seed20_b1، x3_seed21_b1، x4_seed13_b3، x4_seed23_b1.

**اختبار الحزمة هنا:**
- pilot: 3 عينات.
- confirm: عينة واحدة، لفحص مسار ذراع pred فقط. نتيجتها حُذفت بلا تحليل.
- حارس الثبات وإصلاح السطر المقطوع: OK.
