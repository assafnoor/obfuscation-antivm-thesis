# إزالة التعتيم على Kali: confirm وpilot وفحص الثبات (23 نوفمبر)

**شو بيعمل:** بيشغّل أدوات الإزالة المجمّدة (يلي بنيتيها بـ`removal_33`) على عينات confirm وpilot، وبيقيس م1–م4. بياخد الميزات والملفات من `features_33/data` يلي فكّيتيها المرة الماضية، فما في شي جديد لينفك.

**ما بيعدّل أي ملف موجود.** كل شي بينكتب جوّا مجلد `removal_runs_33/`.

**هاد تشغيل طويل:** confirm تقريباً 24 ساعة، والثبات تقريباً 4 ساعات، وpilot تقريباً 20 ساعة (تقديرات من أزمنة العرض). بس فيكي توقفيه بأي وقت بـ`Ctrl+C`، ولما تشغّلي نفس السطر مرة تانية بيكمّل من وين وقف. خلّي الـVM واللابتوب صاحيين وقت الشغل.

## الخطوات

1. تأكدي إنو ما في شي شغّال:

   ```bash
   pgrep -af "removal33|build_features|tigress|klee"
   ```

   لازم ما يطلع شي.

2. فكّي الحزمة:

   ```bash
   cd ~/dobf-schema
   unzip -o /mnt/hgfs/data_shaerd/ch3_tools/dev33/removal_runs_33.zip
   cd removal_runs_33
   ```

3. تجربة على 6 عينات من confirm (شي 5–10 دقايق):

   ```bash
   LIMIT=6 bash run_removal_33.sh confirm
   ```

   لازم تشوفي:
   - `frozen tools: OK` و`GAMBA SELFTEST PASS`
   - `rows 6 of 6` و`errors=0` بالأسطر التلاتة (pred وoracle وo2)
   - `STATUS DONE`

   التجربة بتنكتب بمجلد لحالها، وما بتأثر عالتشغيل الحقيقي.

4. confirm كامل (تقريباً 24 ساعة):

   ```bash
   JOBS=3 systemd-inhibit --what=sleep:idle --why="removal confirm" bash run_removal_33.sh confirm 2>&1 | tee -a removal_confirm.log
   ```

   - كل شوي بيطبع سطر متل `10/5940`، هاد التقدّم.
   - إذا بدك توقفي: `Ctrl+C`. ولما بدك تكمّلي، نفس السطر بالضبط.
   - إذا `systemd-inhibit` طلب كلمة سر أو طلع منه خطأ، شغّلي نفس السطر بدون `systemd-inhibit --what=sleep:idle --why="removal confirm"`.
   - بالآخر لازم يطلع `STATUS DONE`.

   بعدها انسخي وابعتيلي:

   ```bash
   cp removal_confirm_33.tgz removal_confirm.log /mnt/hgfs/data_shaerd/
   ```

5. فحص الثبات (تقريباً 4 ساعات). بيشتغل بس بعد ما يخلص confirm كلّه:

   ```bash
   JOBS=3 systemd-inhibit --what=sleep:idle --why="removal stability" bash run_removal_33.sh stability 2>&1 | tee -a removal_stability.log
   cp removal_stability_33.tgz removal_stability.log /mnt/hgfs/data_shaerd/
   ```

6. pilot (تقريباً 20 ساعة):

   ```bash
   JOBS=3 systemd-inhibit --what=sleep:idle --why="removal pilot" bash run_removal_33.sh pilot 2>&1 | tee -a removal_pilot.log
   cp removal_pilot_33.tgz removal_pilot.log /mnt/hgfs/data_shaerd/
   ```

**إذا طلع `FROZEN TOOLS CHANGED`، أو `GAMBA does not answer`، أو `STATUS INCOMPLETE` بعد ما خلص، أو أي خطأ:** لا تمسحي شي، ابعتيلي الـlog.
