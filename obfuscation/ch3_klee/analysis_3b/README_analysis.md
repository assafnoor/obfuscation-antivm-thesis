# سكريبت التحليل المجمّد (PREREG_3.2b §9، والتعديل A4)

| الملف | الوظيفة |
|---|---|
| `analysis_3b.py` | التحليل المسجّل (مكتبة Python القياسية فقط). المواصفات S1–S8 في رأس الملف وفي A4 |
| `cross_3b.py` | فحص تقاطعي مستقل: يعيد حساب الأرقام الأساسية بـnumpy/scipy دون استيراد `analysis_3b.py` |
| `test_analysis_3b.py` | اختبارات على بيانات اصطناعية معروفة الجواب، وعلى الدوال الأساسية مقابل scipy |
| `test_log_3b.txt` | ناتج الاختبارات قبل التجميد |
| `complexity_3b.tsv` | ρ_V وρ_N وV0 وN_H0 لكل عينة مسحوبة، من `meta.json` المسجّلة (بيانات الفصل 2، لا نتائج KLEE) |

**التشغيل بعد وصول النتائج:**

```bash
python3 -I analysis_3b.py --results results_3b.tsv --complexity complexity_3b.tsv --out out
python3 cross_3b.py --results results_3b.tsv --complexity complexity_3b.tsv --analysis out/analysis_3b.json
```

**أي تغيير على هذه الملفات بعد التجميد** يُسجَّل كتعديل مؤرّخ، ويُبلَّغ في الفصل.
