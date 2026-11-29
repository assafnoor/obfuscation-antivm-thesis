# تشغيل `pt_regen_33.sh` على Kali (مرة وحدة، نحو 15–30 دقيقة)

**ليش:** لاقينا إنو `gen.c` مو نفس الشكل اللي بيطبعه Tigress للبرنامج حتى بلا تعتيم. CIL بيفك `&&` و`||` وبيحذف الـ`if` الفاضية. لهيك الصنف «غير معتّم» لازم ياخد «pass-through» من Tigress، يعني SoftwareMetrics بس بلا أي تحويل.
- هالملفات موجودة لأصول pilot والعرض.
- أصول confirm ما إلها، لأن السكريبت القديم كان يمسحها.
- السكريبت بيولّدها من جديد، وبيولّد كمان نسخة لبرامج Coreutils الثمانية وSQLite.

**ما بيعدّل أي ملف موجود.** بيكتب بس بمجلد جديد اسمه `pt_33/`.

## الخطوات

1. انسخي `pt_regen_33.sh` لمجلد `dobf-pipeline`:

   ```bash
   cp /mnt/hgfs/data_shaerd/ch3_tools/dev33/pt_regen_33.sh "/home/noor/dobf-schema/dobf-pipeline-step1-package (1)/dobf-pipeline/"
   cd "/home/noor/dobf-schema/dobf-pipeline-step1-package (1)/dobf-pipeline"
   sha256sum pt_regen_33.sh
   ```

   لازم يطلع:
   `80c8522b49e3d0df8720bafeff941360861d10462ce328a778a385652cc8f726`

2. تأكدي إنو ما في شي شغّال:

   ```bash
   pgrep -a tigress ; pgrep -af run32a ; pgrep -af _layer.py
   ```

   لازم ما يطلع شي.

3. تأكدي إنو `TIGRESS_HOME` معرّف، متل ما كان وقت التعتيم:

   ```bash
   echo $TIGRESS_HOME ; ls $TIGRESS_HOME/tigress.h
   ```

4. شغّلي:

   ```bash
   bash pt_regen_33.sh 2>&1 | tee pt_regen_33.log
   ```

   - **الأطول:** SQLite، نحو دقيقة وذاكرة نحو 1.3 GB. سكّري المتصفح قبل.
   - **إذا انقطع:** شغّليه مرة تانية، بيكمّل من وين وقف.

5. بالآخر بيطلع جدول `=== summary`. المطلوب:
   - `synthetic/demo`: `items=6 tigress_fail=0 identical=6 different=0`
   - `synthetic/pilot`: `items=160 tigress_fail=0 identical=160 different=0`
   - `synthetic/confirm`: `items=180 tigress_fail=0` (ما في شي نقارن معو، هاد طبيعي)
   - `coreutils/programs`: `items=8 tigress_fail=0`
   - `coreutils_repeat/repeat`: `identical=1`
   - `sqlite/program`: `items=1 tigress_fail=0`

6. انسخي النتيجة للمجلد المشترك:

   ```bash
   cp pt_33.tgz pt_regen_33.log /mnt/hgfs/data_shaerd/
   ```

**إذا طلع `different` أو `tigress_fail` غير 0:** لا تعيدي شي. ابعتي `pt_regen_33.log` و`pt_33/pt_results.tsv`.
