# P4 — إعادة إنتاج العينة العشوائية المسجّلة (4.1_build_plan.md §3)

**ما هو:** إعادة توليد وتعتيم الوحدات المسحوبة في `p4_draw.json` (sha256 `a6462896…`) من مجلد جديد بالأدوات المسجّلة، ثم مقارنتها بسجلات `meta.json`. النتيجة تدخل جملة واحدة في §2.8 من الفصل الثاني.

**الحجم المتوقع:** 18 أصلاً اصطناعياً (عرض 1 + pilot 8 + تأكيدي 9) × 33 وصفة + 3 دوال Coreutils × 15 + 3 دوال SQLite × 15. من أصل 36 عينة عرض، 33 فقط يعيد إنتاجها `run32a.sh verify` (VZ1 وVZ2 وSP-Fall خارج النطاق بنص القاعدة: «يُقارن كل ما يُنتج»).
**الزمن:** الجزء الاصطناعي دقائق (≈0.77 ث للعينة في 3.2أ). دوال SQLite الثلاث كلها من الـ27 التي قُتل فيها Tigress في Flatten، وزمنها المسجّل 5.8 ساعة (R42). المجموع إذن **≈ 6 ساعات أو أكثر** على نفس الـVM.

## ما يلزم على جهاز Kali
- `TIGRESS_HOME` مضبوط، Tigress 4.2.1، gcc 15.2، Python 3.
- مجلد `dobf-pipeline` الذي فيه `tools/` و`config/` (الأدوات تُنسخ منه ويُتحقق من hash كل منها؛ أي اختلاف ⇒ يتوقف السكريبت).
- `coreutils-9.10.tar.xz` و`sqlite-amalgamation-3540100.zip` (الأرشيفان المسجّلان).
- الملفات المجمّدة: `p4_draw.json` (من المشروع)، `selection_coreutils.json`، `selection_large.json`.
- حزم الـmetadata الأربع مفكوكة في مجلد واحد: `dobf_meta_25oct_part1_base.zip`، `part2_pilot`، `part3_confirm`، `dobf_meta_lrg_30oct.zip`.

## الخطوات
```bash
mkdir ~/p4_run && cd ~/p4_run                 # مجلد جديد فارغ
cp /path/to/p4_kit/* .                         # p4_run.sh, p4_prepare.py, p4_compare.py
cp /path/to/{p4_draw.json,selection_coreutils.json,selection_large.json} .
bash p4_run.sh /path/to/dobf-pipeline /path/to/coreutils-9.10.tar.xz /path/to/sqlite-amalgamation-3540100.zip /path/to/dobf_meta_unpacked
```
إذا انقطع التشغيل، يُعاد الأمر نفسه: الأدوات تتخطى العينات التي لها `.done`.

**أرسلي لي بعدها:** `p4_report.txt`، `p4_rows.tsv`، `p4_tools_check.txt`، `p4_env.txt`، `p4_steps.log`.

## ماذا يُقارن (`p4_compare.py`)
لكل عينة: (أ) R-src — sha256 لـ`gen.c` المولّد من جديد مقابل `source.sha256` (اصطناعي)، وsha256 للأرشيف مقابل المسجّل (Coreutils، SQLite)؛ (ب) R-met — `(V، N، E، N_H)` للدالة الهدف بعد كل خطوة = `metrics.chain`، و`m` (حيث سُجّل) و`n_new`؛ (ج) الحالة: ok ⇔ ok، `equivalence_failure` بنفس عدد الحالات المختلفة، `tigress_error` بنفس `rc`. R-norm لا يُحسب هنا (يُذكر «Значение не рассчитано»).

**اختُبر هنا (بلا Tigress):** على بيانات مسجّلة حقيقية — إعادة تشغيل العرض `samples_verify` (198 عينة) وعينات Coreutils (840) وSQLite (900) مقابل سجلاتها: R-met والحالة تطابقت في الكل، بما فيها 216 عينة قُتل فيها Tigress (`rc = −9`) والعينتان غير المتكافئتين. `p4_prepare.py` اختُبر على نسخ الأدوات الموجودة في `data_shaerd` (run32a.sh md5 `352c0ac6`، coreutils_layer.py `fc6c2d19`، large_layer.py `ffa81357` كلها مطابقة للسجل). **لم يُختبر:** التشغيل الفعلي بـTigress (`p4_run.sh`) — يُنفَّذ على جهازك فقط.

## الجملة التي تدخل §2.8 بعد التشغيل
- إن نجح: «Проверка выполнена в новом каталоге с зарегистрированными версиями инструментов: для [N] из [N] повторно сформированных образцов совпали исходная программа, цепочка метрик и статус (сценарии VZ1, VZ2 и SP-Fall демонстрационного этапа не воспроизводятся опубликованным скриптом и по правилу в проверку не входили).»
- إن ظهرت فروق: تُذكر كما هي بعددها ونوعها، ولا تُعدَّل القاعدة.
