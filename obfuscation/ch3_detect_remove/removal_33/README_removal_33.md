# فحص أدوات الإزالة على Kali: عينات العرض الـ216 (النسخة 2، 22 نوفمبر)

**ليش على Kali:** إزالة EA بطيئة، وبتاخد لحد 5 دقايق للعينة الوحدة. بيئتي فيها معالجين بس، والـVM فيها 4 وأسرع. وبعد التجميد رح نشغّل نفس الأدوات على confirm وpilot هونيك كمان. هالفحص هو الشرط الأخير قبل التجميد: كل طريقة إزالة لازم تحافظ على سلوك البرنامج بالعينات الـ216 كلها.

**ما بيعدّل أي ملف موجود.** كل شي بينكتب جوّا مجلد `removal_33/`.

**ليش مرة تانية:** بالتشغيل الأول GAMBA ما جاوب ولا مرة على Kali، لأن Python 3.14 غيّرت طريقة تشغيل العمليات الفرعية. فـEA ما عمل شي، ونتيجة `PASS` يومها ما كانت بتعني شي. صلّحت هالشي، وصار في كمان اختبار لـGAMBA جوّا البنا. وصار AO يشتغل مرتين، مرة قبل فك التسطيح ومرة بعده.

**شو تغيّر بالحكم:** صار في ملف مرجع جوّا الحزمة (`tools/ref/demo_ref_container.json`)، وهو نتيجة نفس الأدوات عندي على الـ216. الحكم صار يتأكد إنو كل عينة EA اشتغل فيها EA عندي، يشتغل فيها EA عند Kali كمان.

**مهم:** خلّي الـVM صاحية طول التشغيل، يعني بلا Sleep وبلا Suspend. بالتشغيل الماضي ضاعت تقريباً 7 ساعات وهي واقفة. ونفس الشي للابتوب نفسه: خلّيه عالشاحن، وحطّي بإعدادات الطاقة بويندوز Sleep = Never طول ما الفحص شغّال.

## الخطوات

1. فكّي الحزمة فوق القديمة. GAMBA وملفات `data/` بيضلّوا:

   ```bash
   cd ~/dobf-schema
   unzip -o /mnt/hgfs/data_shaerd/ch3_tools/dev33/removal_33_kali.zip
   cd removal_33
   rm -f work/demo_check.jsonl work/demo_check_summary.txt demo_check_33.tgz
   ```

2. ابني الأدوات وشغّلي الاختبارات الذاتية، بياخد تقريباً دقيقتين:

   ```bash
   pgrep -a tigress ; pgrep -a klee        # لازم ما يطلع شي
   bash build_33.sh
   ```

   - لازم يطلع `GAMBA SELFTEST PASS`، وبعدو `== BUILD OK` بالآخر.
   - إذا طلب تنزيل `numpy scipy z3-solver`، هو بينزّلهم لحاله بـpip.
   - إذا طلع `MISSING: ...`، نفّذي: `sudo apt install clang-18 llvm-18-dev`.

3. جرّبي أول شي على 6 عينات بس، بياخد تقريباً 5–10 دقايق:

   ```bash
   LIMIT=6 bash run_demo_check_33.sh
   ```

   - لازم يطلع `m1_ok=6` بالأسطر التلاتة.
   - بين هالـ6 في عينتين EA. فلازم بسطر `EA oracle samples` يكون `>=1 replacement here 2` و`reference-active but not here: 0`.
   - بالآخر رح يطلع `VERDICT CHECK`، وهاد طبيعي لأنو 6 عينات بس مو 216.

4. شغّلي الفحص الكامل، بياخد تقريباً 2–3 ساعات (تقدير: عندي ذراع وحدة من التلاتة أخدت ساعة بمعالجين):

   ```bash
   rm -f work/demo_check.jsonl
   JOBS=3 systemd-inhibit --what=sleep:idle --why="demo check" bash run_demo_check_33.sh 2>&1 | tee run_demo_check.log
   ```

   - `systemd-inhibit` بيمنع Kali تنام طول ما الأمر شغّال. إذا طلب كلمة سر أو طلع منه خطأ، شغّلي نفس السطر بدون `systemd-inhibit --what=sleep:idle --why="demo check"`.

   - إذا انقطع، شغّليه مرة تانية، بيكمّل من وين وقف. بس **لا تمسحي** `work/demo_check.jsonl` هالمرة.
   - المطلوب بالآخر: `VERDICT PASS`. هلق صار أشد من قبل: بيتأكد كمان إنو EA اشتغل فعلاً.

5. انسخي النتايج:

   ```bash
   cp demo_check_33.tgz build_33.log run_demo_check.log /mnt/hgfs/data_shaerd/
   ```

**إذا طلع `CHECK` أو `m1 failures` فيها شي:** لا تعيدي شي، بس ابعتي الملفات التلاتة.
