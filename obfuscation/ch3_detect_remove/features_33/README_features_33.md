# حساب ميزات الكشف على Kali: pilot وconfirm وCoreutils وSQLite (23 نوفمبر)

**شو بيعمل:** بيفك أرشيفات الإصدار، وبيحسب ميزات الكشف (38 ميزة لكل عينة) لكل طبقات القياس، بنفس الأدوات المجمّدة يلي بنيتيها بـ`removal_33`. ما بيدرّب شي وما بيزيل شي. التدريب بعدين عندي.

**ما بيعدّل أي ملف موجود.** كل شي بينكتب جوّا مجلد `features_33/`. بيحتاج شي 4.5 GB، فلازم يكون في 6 GB فاضيين عالأقل.

**مهم:** خلّي الـVM واللابتوب صاحيين طول التشغيل، متل المرة الماضية.

## الخطوات

1. تأكدي إنو ما في شي شغّال، وإنو في مساحة:

   ```bash
   pgrep -af "removal33|build_features|tigress|klee"
   df -h ~
   ```

   - السطر الأول لازم ما يطلع شي.
   - بالسطر التاني، الرقم تحت `Avail` لازم يكون 6G أو أكتر.

2. فكّي الحزمة:

   ```bash
   cd ~/dobf-schema
   unzip -o /mnt/hgfs/data_shaerd/ch3_tools/dev33/features_33_kali.zip
   cd features_33
   ```

3. جرّبي أول شي على 70 صف من كل طبقة، بياخد شي 5–10 دقايق (أكترها لفك الأرشيف):

   ```bash
   LIMIT=70 bash run_features_33.sh
   ```

   لازم تشوفي:
   - `frozen tools: OK` و`archives: OK`
   - بكل طبقة من الأربعة: `"ok": 70, "failed": 0`
   - بالآخر `VERDICT CHECK`. هاد طبيعي لأنها تجربة صغيرة.

   إذا طلع `zstd missing`، نفّذي `sudo apt install zstd` وأعيدي.

4. الحساب الكامل، بياخد تقريباً ساعة (تقدير):

   ```bash
   JOBS=3 systemd-inhibit --what=sleep:idle --why="features" bash run_features_33.sh 2>&1 | tee features_33.log
   ```

   - السكريبت بيمسح نتايج التجربة لحالو قبل ما يبلّش.
   - إذا `systemd-inhibit` طلب كلمة سر أو طلع منه خطأ، شغّلي نفس السطر بدون `systemd-inhibit --what=sleep:idle --why="features"`.
   - إذا انقطع، شغّليه مرة تانية بنفس السطر، بيكمّل من وين وقف.
   - المطلوب بالآخر: `VERDICT PASS`.

5. انسخي النتايج:

   ```bash
   cp features_33.tgz features_33.log /mnt/hgfs/data_shaerd/
   ```

**إذا طلع `CHECK` بالحساب الكامل، أو `FROZEN FILE CHANGED`، أو أي خطأ:** لا تعيدي شي، بس ابعتيلي `features_33.log`.
