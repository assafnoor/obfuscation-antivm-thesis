# فحوص تثبيت KLEE (I1–I7) — PREREG_3.2b §11

**الإصدار:** install_3b v3.1 (10 نوفمبر 2026): **بلا Docker**، بقرار نور.
- **sha256 للملفات:** في `SHA256SUMS`.
- **الحالة:** مختبَر في بيئة Claude (التفاصيل في `TESTED_HERE.md`)، **لم يُشغَّل بعد على Kali**.

لا يعدّل أي سكريبت شيئاً في النظام، باستثناء `install_klee_native.sh`: يثبّت حزم البناء بـapt، ويبني KLEE في مجلد البيت. الفحوص ترفض البدء إن وُجدت عملية `klee` شغّالة.

## الملفات

| الملف | الوظيفة |
|---|---|
| `install_klee_native.sh` | يبني KLEE 3.3 من المصدر على Kali ويثبّته في `~/klee-3.3` |
| `run_install_3b.sh` | يشغّل الفحوص I1–I7 |
| `tools/install_checks_3b.py` و`tools/inner_3b.py` | منطق الفحوص (Python، مكتبة قياسية فقط) |
| `harness_3b.c` | الـharness من PREREG §5 مع حارس على `printf` |
| `toys/` | خمسة برامج لعبة صغيرة للفحوص I5 وI7 |
| `AMENDMENT_DRAFT_3b.md` | مسودة التعديلات المقترحة على PREREG (لا تُطبَّق قبل نتائج Kali) |
| `TESTED_HERE.md` | ما اختُبر قبل الإرسال وما لم يُختبر |

## الخطوات على Kali

### 0) Snapshot للـVM (أنصح به)

### 1) فكّ الضغط والتحقق

ضعي `klee_install_3b.zip` و`samples_demo.tgz` في مجلد واحد، مثلاً `~/ch3`:

```bash
cd ~/ch3
unzip klee_install_3b.zip
cd klee_install_3b
chmod +x *.sh
sha256sum -c SHA256SUMS            # كل الأسطر OK
```

### 2) بناء KLEE (مرة واحدة)

```bash
./install_klee_native.sh
```

- يطلب كلمة سر sudo مرة واحدة.
- يعرض قائمة الحزم ويسألك قبل التثبيت: اكتبي `y`.
- **اختيار LLVM والمترجم:** يجرّب بترتيب ثابت: `18:default`، ثم `18:gcc15`، ثم `19:default`، ثم `19:gcc15`، ثم `17:default`.
  - لكل خيار يعمل فحصاً سريعاً ثم يبني. إن فشل ينتقل إلى التالي.
  - على Kali بعد التحديث (GCC 16) المتوقع `18:gcc15`.
  - KLEE 3.3 يوصي بـLLVM 18 ويدعم 17–19 كاملاً.
- **بالآخر لازم يطلع:** `SELECTED LLVM ..., C++ toolchain: ...`.
- **بالآخر لازم يطلع:** `SMOKE TEST: OK`.
- **إن فشل:** ابعتيلي الملف `~/klee-build-3.3/install_klee_native.log`.

### 3) تجربة سريعة للفحوص (نحو 15 دقيقة)

```bash
./run_install_3b.sh native --demo ../samples_demo.tgz --quick --out install_quick
```

- **في الآخر جدول `SUMMARY`.** إذا كل الأسطر `PASS` أو `INFO` أو `QUICK`، كمّلي.
- **إذا في `FAIL`:** ابعتيلي `install_quick/install_3b.txt`.
- **استثناء I7:** إذا كان الـFAIL في I7 بسبب الذاكرة، كمّلي برضو على الخطوة 4. هذه نتيجة نحتاجها، لا خطأ في السكريبت.

### 4) التشغيل الكامل (هذا ما يُعتمد)

```bash
./run_install_3b.sh native --demo ../samples_demo.tgz --out install_3b
```

- **الزمن:** في بيئتي نحو 25 دقيقة. الحد الأعلى المبرمج، إن انتهت كل التشغيلات بمهلاتها، نحو 3.5 ساعات.
- **قبل التشغيل:** سكّري المتصفح والبرامج الثقيلة، ولا تشغّلي السكريبت مرتين.
- **في I7:** الـVM تبطئ نحو دقيقتين لأننا نملأ الذاكرة عمداً. يتوقف تلقائياً إن نزلت الذاكرة المتاحة تحت 400 MB.
- **القرص:** نحو 0.35 GB في `install_3b/work/`.

### 5) إرسال النتائج

```bash
cd install_3b
tar czf ../install_3b_results.tgz install_3b.txt install_3b.sha256 install_3b.json flags_3b.json klee_cmd_3b.txt logs/*.txt
```

ضعي `install_3b_results.tgz` في `data_shaerd`.

## ماذا يفحص كل بند ومتى يُعدّ PASS

| # | الفحص | PASS إذا |
|---|---|---|
| I1 | إصدارات المضيف، KLEE، LLVM/clang/llvm-link، الحلّال الافتراضي | وُجدت الأدوات و**major clang = major LLVM لـKLEE** |
| I2 | `--help`: `max-time`، `exit-on-error-type` (مع `Assert`)، `max-memory`، `rng-initial-seed` | الأربعة موجودة |
| I3 | ترجمة 216 `obfuscated.c` و6 `original.c` بسلّم أعلام ثابت، ثم ربط كل ملف مع الـharness | الكل يترجم بدرجة واحدة من السلّم، والكل يُربط، والـI/O يُحلّ للـharness؛ الأعلام في `flags_3b.json` |
| I3b | (إضافي) ثنائي clang لكل ملف مقابل ثنائي gcc للأصل على 12 مدخلاً | يُسجَّل عدد الاختلافات |
| I4 | أصل العرض الأول: `x*` من `Random('install_3b_I4')`، و`y*` بـgcc مرتين، ثم KLEE | `solved`، و`x` المستخرج يطبع `y*` في ثنائي gcc |
| I4b | (إضافي) نفس الأصل على AO_k2 وF_sb وEA_R1 وSP | يُسجَّل |
| I5 | (a)→`solved`، (b)→`exhausted_no_solution`، (c)→`timeout` بـ`--max-time=60`؛ و(d) تجاوز المهلة داخل استعلام | الثلاثة تطابق |
| I6 | الأصل (وAO_k2) بـseed=1 مرتين وseed=2 مرة | INFO |
| I7 | تشغيلان متوازيان على النواتين 0 و1 بـ`--max-memory=3000` | لا swap، والتثبيت على النواة صحيح، ولا OOM |

**seeds الفحص:** `install_3b_I4` و`install_3b_I3b` نصوص مختلفة عمداً عن seeds الـPREREG، فلا تمسّ السحب ولا الأسرار.

**المهلات هنا ليست τ:**
- I4 = 1800 ث، وI4b وI6 = 900 ث، وI5 = 60 ث (و(d) = 30 ث)، وI7 = 120 ث.
- يُفرض حدّ خارجي: SIGINT عند المهلة + max(60 ث، 10 %)، ثم SIGKILL بعدها بـ60 ث.

## وضع Docker (اختياري، لم يعد الطريق الأساسي)

```bash
./run_install_3b.sh docker --image klee/klee:3.3 --demo ../samples_demo.tgz
```

يحتاج Docker مثبّتاً. وجود الوسم `klee/klee:3.3` غير متحقق منه.
