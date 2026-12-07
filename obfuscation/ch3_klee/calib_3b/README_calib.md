# المعايرة على عينات العرض (PREREG_3.2b §7)

**الإصدار:** calib_3b v2 (11 نوفمبر 2026، بعد A3). sha256 لكل ملف في `SHA256SUMS`.

**التغيير عن v1:** المرحلة B تقرأ قرار A3 (`a3_3b.json`): أصلا العرض من O1 فقط (s02، s10)، وτ = 3600 ث محسوبة بنفس الصيغة على هذين الأصلين (`tau_3b_A3.json`). المرحلة A لم تتغيّر، ولا تُعاد.

**ما لا يتغيّر:** الـharness، وأعلام الترجمة، وأمر KLEE، ودالة التصنيف، وJ = 2. كلها كما ثُبّتت في A1، وملفاتها منسوخة كما هي من حزمة التثبيت (السكريبت يتحقق من sha256 قبل البدء).

**المعايرة على عينات العرض فقط.** لا تمسّ أصول القياس ولا seeds الـPREREG. أرقامها لتقدير الميزانية ولا تدخل أي تحليل.

## المرحلة A: أصول العرض الستة (الآن)

```bash
cd ~/dobf-schema/ch3
cp /mnt/hgfs/data_shaerd/calib_3b.zip . && unzip -o calib_3b.zip
cd calib_3b && sha256sum -c SHA256SUMS && cd ..
bash calib_3b/run_calib_3b.sh phase-a --demo /mnt/hgfs/data_shaerd/samples_demo.tgz
```

- **ما تفعله:** تشغّل KLEE على البرامج الستة غير المعتّمة، بمهلة 3600 ث لكل واحد، تشغيلين بالتوازي.
- **المدة:** أسوأ حالة نحو 3.5 ساعات (لو انتهت كلها بالمهلة). المتوقع أقل بكثير.
- **قبل التشغيل:** سكّري المتصفح والبرامج الثقيلة. لا تشغّليه مرتين.
- **إن انقطع:** أعيدي نفس الأمر، والمنتهي لا يُعاد.
- **بالآخر يطبع:** `== PHASE A DONE ==`، وزمن كل أصل، وقيمة τ. يكتب `tau_3b.json`، وبعدها **τ لا تتغيّر**.
- **إن طبع `STOP:`:** انسخيه وابعتيلي ياه.

ثم:

```bash
bash calib_3b/run_calib_3b.sh pack
cp ~/dobf-schema/ch3/calib_3b_out/calib_3b_results.tgz /mnt/hgfs/data_shaerd/
```

## المرحلة B: العينات المعتّمة لأصلي O1 (بعد A3)

**قبل التشغيل، فكّي v2 فوق المجلد القديم.** مجلد النتائج `calib_3b_out` يبقى كما هو، وفيه نتائج المرحلة A:

```bash
cd ~/dobf-schema/ch3
cp /mnt/hgfs/data_shaerd/calib_3b.zip . && unzip -o calib_3b.zip
cd calib_3b && sha256sum -c SHA256SUMS && cd ..
bash calib_3b/run_calib_3b.sh phase-b --demo /mnt/hgfs/data_shaerd/samples_demo.tgz
```

- **ما تفعله:** 66 تشغيلاً (2 أصل × 33 سيناريو)، كل واحد بمهلة 3600 ث، تشغيلين بالتوازي.
- **الترتيب:** P1 ثم P2 ثم P3 ثم P4.
- **المدة:** أسوأ حالة نحو 36 ساعة، إن انتهت كلها بالمهلة. الأصول نفسها تُحلّ في 1 و17 ث، فالمتوقع أقل بكثير.
- **إن انقطع:** أعيدي نفس الأمر، والمنتهي لا يُعاد.
- **بالآخر يطبع:** `== PHASE B DONE ==` وجدولاً لكل سيناريو. يكتب `calib_3b.json` و`tau_3b_A3.json`.

ثم:

```bash
bash calib_3b/run_calib_3b.sh pack
cp ~/dobf-schema/ch3/calib_3b_out/calib_3b_results.tgz /mnt/hgfs/data_shaerd/
```

## الملفات الناتجة (في `calib_3b_out/`)

| الملف | المحتوى |
|---|---|
| `tau_3b.json` و`.sha256` | τ بالقاعدة الأصلية وأزمنة الأصول (المرحلة A) |
| `tau_3b_A3.json` و`.sha256` | τ بعد A3 (أصلا O1) |
| `calib_A_runs.tsv`، `calib_B_runs.tsv` | صف لكل تشغيل |
| `calib_3b.json` و`.sha256` | لكل سيناريو: عدد المحلول، ووسيط الجهد للميزانية |
| `secrets_calib_3b.json` | `x*` و`y*` لكل أصل عرض (seed خاص بالمعايرة) |
| `runs/` | مجلدات KLEE |
