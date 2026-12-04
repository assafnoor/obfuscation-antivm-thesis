# Безопасность системы обнаружения Anti-VM — ЛР 1–6 в коде

Этот раздел показывает, как результаты лабораторных работ по дисциплине
«Технологии защиты программного обеспечения» применены к коду ВКР.

| Документ | Лабораторная работа | Что внутри |
|---|---|---|
| [01_threat_model.md](01_threat_model.md) | ЛР 1 | Диаграмма размещения, угрозы по OWASP / CWE / ФСТЭК для каждого узла, найденные в коде уязвимости и их исправления |
| [02_security_architecture.md](02_security_architecture.md) | ЛР 2 | Границы доверия Г1–Г5 и проверки на них, план шифрования, схема аудита, план отказоустойчивости — с привязкой к модулям |
| [03_access_control_ssdlc.md](03_access_control_ssdlc.md) | ЛР 3 | Матрица контроля доступа как код, атрибутные условия П-1…П-8, разделение обязанностей, SSDLC, конвейер CI/CD с 8 контрольными точками, матрица трассировки |
| [../LAB4_CRYPTO.md](../LAB4_CRYPTO.md) | ЛР 4 | Иерархия ключей, шифрование «в покое» (AVENC), ГОСТ-набор, TLS 1.3 / mTLS, Argon2id |
| [05_audit.md](05_audit.md) | ЛР 5 | Схема аудита по мерам РСБ.1–РСБ.8: каталог событий, якоря Ed25519, ротация, пересылка на коллектор, мониторинг и отчёты; сравнение атак ЛР 2 / ЛР 5 |
| [06_fault_tolerance.md](06_fault_tolerance.md) | ЛР 6 | План отказоустойчивости по мерам ОДТ.1–ОДТ.5: резервные узлы CAPE, повторы, автоматические выключатели, журнал заданий, реестр моделей с проверенным откатом, возобновление обучения, зашифрованные подписанные резервные копии, контроль состояния; сравнение сбоев ЛР 2/5 / ЛР 6 |

Статусы в таблицах: **Реализовано** — есть в коде и покрыто тестами;
**Частично** — реализована часть меры; **Проект** — описано в ЛР, но требует
инфраструктуры вне репозитория (веб-API, KMS, настройка гипервизора).

---

## نظرة سريعة بالعربي

طبّقنا مخرجات اللابات الثلاثة على كود المشروع، وكل شي على البرنش `security/labs-1-3`:

* **ЛР 1 (التهديدات):** راجعنا الكود ولقينا ثغرات حقيقية، أهمها: `torch.load` بدون `weights_only` (ممكن تشغيل كود من ملف موديل ملغوم)، و`extractall` بملف تنزيل العينات (zip slip)، وأسماء مجلدات مأخوذة من hash جاي من API خارجي بدون تحقق، وتقارير CAPE بتدخل المحللات بدون أي فحص. كلها انصلحت، والتفاصيل بـ `01_threat_model.md`.
* **ЛР 2 (المعمارية):** كل حدّ ثقة صار إله كود: فحص العيّنة قبل ما تدخل (Г1)، تنظيف تقارير CAPE (Г4)، ملف manifest موقّع لكل موديل وتحميل آمن (Г5)، سجل تدقيق متسلسل بالـ hash ما بيقبل تعديل، وسلوك fail closed.
* **ЛР 3 (المصفوفة وSSDLC):** مصفوفة الصلاحيات صارت ملف سياسة بالكود (`security/policy/runtime_policy.csv`)، وفي اختبار لكل خانة بالمصفوفة مقارنةً بجدول اللاب. والـ SSDLC صار pipeline حقيقي على GitHub Actions فيه 8 نقاط تحقق.
* **ملاحظة صريحة:** كل اللي بيحتاج بنية تحتية برّا الريبو (web API مع مصادقة، KMS، إعدادات الهايبرفايزر) مكتوب بالجداول بحالة «Проект». وبالـ CLI الدور بيتحدد من متغير بيئة `ANTIVM_ROLE`، وهاد مو مصادقة حقيقية، بس الـ PEP/PDP جاهزين يشتغلوا مع مصادقة حقيقية بس تنضاف.

---

## Как пользоваться

```bash
pip install -r requirements.txt

# роль задаётся на каждый запуск (матрица доступа, ЛР 3)
ANTIVM_ROLE=ml_engineer python -m models.train data/synthetic_dataset.jsonl
ANTIVM_ROLE=analyst     python pipeline.py --reports reports/<sha256>/ --no-cape
ANTIVM_ROLE=auditor     python -m security.audit verify logs/audit.jsonl

# целостность моделей
python -m security.model_integrity keygen --out-dir ~/antivm-keys   # ключи — вне репозитория
python -m security.model_integrity sign   checkpoints/best_model.pt --key ~/antivm-keys/model_signing.key
python -m security.model_integrity verify checkpoints/best_model.pt --pubkey ~/antivm-keys/model_signing.pub
```

Если `checkpoints/best_model.pt` был обучен до этих изменений, у него нет
манифеста и конвейер откажется его загружать (fail closed). Если источник
модели доверенный, создайте манифест командой `sign`, либо переобучите модель.

| Переменная | Назначение |
|---|---|
| `ANTIVM_ROLE`, `ANTIVM_USER`, `ANTIVM_GROUP` | Субъект доступа для CLI (роль, имя, рабочая группа для П-1) |
| `ANTIVM_AUDIT_LOG`, `ANTIVM_AUDIT_HMAC_KEY` | Путь журнала аудита; ключ HMAC для цепочки записей |
| `ANTIVM_AUDIT_KEYSTORE`, `ANTIVM_AUDIT_ANCHOR_KEY` / `_PUB` / `_DIR` / `_EVERY`, `ANTIVM_AUDIT_MAX_BYTES`, `ANTIVM_AUDIT_WARN_FREE_MB` / `_MIN_FREE_MB`, `ANTIVM_AUDIT_FORWARD` (+ `_CA`, `_CERT`, `_KEY`), `ANTIVM_AUDIT_SPOOL`, `ANTIVM_CORRELATION_ID` | ЛР 5: ключи HMAC из хранилища ЛР 4, якоря, ротация, пороги места, коллектор, корреляция (см. [05_audit.md](05_audit.md)) |
| `ANTIVM_MODEL_SIGNING_KEY`, `ANTIVM_MODEL_VERIFY_KEY`, `ANTIVM_REQUIRE_SIGNED_MODEL` | Ключи Ed25519 для манифестов; `1` — принимать только подписанные модели |
| `ANTIVM_MAX_SAMPLE_BYTES`, `ANTIVM_MAX_REPORT_BYTES`, `ANTIVM_MAX_REPORT_CALLS`, `ANTIVM_MAX_MODEL_BYTES` | Ограничения размеров (CWE-400) |
| `CAPE_CA_BUNDLE`, `CAPE_CLIENT_CERT`, `CAPE_CLIENT_KEY`, `ANTIVM_ALLOW_INSECURE_CAPE` | TLS / mTLS к CAPE; явное разрешение HTTP в изолированной лаборатории |
| `CAPE_API_URLS`, `ANTIVM_RETRY_*`, `ANTIVM_BREAKER_*`, `ANTIVM_STATE_DIR`, `ANTIVM_MODEL_REGISTRY`, `ANTIVM_MODEL_FALLBACK` / `_MIN_VERSION`, `ANTIVM_BACKUP_*` | ЛР 6: узлы CAPE, повторы и выключатели, журнал заданий, реестр моделей и откат, резервное копирование (см. [06_fault_tolerance.md](06_fault_tolerance.md)) |

### Проверки локально

```bash
pip install -r requirements-dev.txt pre-commit && pre-commit install
python -m pytest                                          # КТ 5
python -m resilience.health --no-cape                     # ЛР 6: ok / degraded / down
bandit -c pyproject.toml -r . -lll                        # КТ 3
semgrep scan --config .semgrep/ --error --severity ERROR --metrics off
python scripts/pip_audit_gate.py -- -r requirements.lock --require-hashes --disable-pip   # КТ 4
python scripts/model_gate.py --workdir /tmp/model-gate    # КТ 6 (~2 мин на CPU)
```

### Что нужно включить вручную в настройках GitHub

Эти меры из ЛР 3 нельзя задать файлами репозитория:

1. **Branch protection** для `main`: изменения только через pull request,
   обязательные проверки workflow `security`, «Require review from Code Owners»,
   запрет force-push (Таблица 5, Таблица 6 правило 3).
2. **Environment `release`** с обязательным рецензентом — ответственным за ИБ
   (Таблица 6 правило 4: обучивший модель не утверждает её выпуск).
3. **Secret `MODEL_SIGNING_KEY`** и публичный ключ в `security/trust/` —
   см. [security/trust/README.md](../../security/trust/README.md).
4. **Private vulnerability reporting** (см. [SECURITY.md](../../SECURITY.md)).
