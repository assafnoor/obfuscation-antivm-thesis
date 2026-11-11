# ЛР 1 — диаграмма размещения и угрозы, применённые к коду

## 1. Диаграмма размещения

```mermaid
flowchart TB
    subgraph WS["Рабочая станция аналитика"]
        CLI["CLI: pipeline.py, models/train.py"]
    end
    subgraph PIPE["Сервер конвейера обработки"]
        ST["core/static_triage.py"]
        HATA["core/taint_approximator.py (HATA)"]
        CEDBA["core/differential_analyzer.py (CEDBA)"]
        DET["models/detector.py (Transformer + MLP)"]
        SEC["security/ — проверки, аудит, политика доступа"]
    end
    subgraph CAPE["Сервер CAPE sandbox"]
        A["Среда A — эталонная ВМ"]
        B["Среда B — защищённая ВМ"]
        C["Среда C — имитация железа"]
    end
    subgraph STORE["Хранилище данных и моделей"]
        DS["датасеты (JSONL / HDF5)"]
        CK["checkpoints/*.pt + *.manifest.json"]
        LOG["logs/audit.jsonl"]
    end
    CLI -- "PE / ELF файл" --> ST
    PIPE -- "REST API (core/cape_client.py)" --> CAPE
    CAPE -- "JSON-отчёты" --> HATA
    HATA --> DET
    CEDBA --> DET
    DET -- "вердикт" --> CLI
    PIPE <--> STORE
```

Узлы совпадают с ЛР 1 (Рис. 1); на диаграмме указаны модули репозитория,
развёрнутые на каждом узле.

## 2. Угрозы по узлам и что сделано в коде

| Узел | OWASP Top 10:2025 | CWE | ФСТЭК (bdu.fstec.ru) | Мера в коде | Статус |
|---|---|---|---|---|---|
| Рабочая станция аналитика | A07 Authentication Failures | CWE-287 | УБИ.008 | Роль субъекта проверяется политикой доступа на каждом входе CLI (`security/access_control.py`). В режиме CLI роль задаётся переменной `ANTIVM_ROLE` — это **не аутентификация**; аутентификация появится с веб-API, PEP/PDP к этому готовы | Частично |
| Сервер конвейера | A10 Mishandling of Exceptional Conditions; A08 Software or Data Integrity Failures | CWE-125, CWE-20, CWE-400; CWE-1039 | Отказ в обслуживании при обработке искажённых данных | Санитайзер отчётов CAPE, ограничения размеров, изоляция ошибок разбора PE, фаззинг (`security/report_sanitizer.py`, `core/static_triage.py`, `fuzz/`); проверка устойчивости модели к «шумовым» вызовам API в КТ 6 | Реализовано / частично (CWE-1039 — только на синтетике) |
| Сервер CAPE (среды A/B/C) | A06 Insecure Design | CWE-653, CWE-693 | Выход процесса за пределы ВМ (номер УБИ уточняется) | Изоляция ВМ задаётся конфигурацией CAPE/гипервизора — вне репозитория. В коде: защищённый канал к CAPE (TLS/mTLS, отказ передавать токен по HTTP), проверка образца перед отправкой, лимит размера отчёта | Частично |
| Хранилище данных и моделей | A02 Security Misconfiguration; A04 Cryptographic Failures | CWE-284, CWE-311; CWE-494, CWE-502 | НСД к защищаемой информации | Манифест SHA-256 + подпись Ed25519 для контрольных точек, `torch.load(weights_only=True)`; образцы хранятся в зашифрованном ZIP по умолчанию. Шифрование датасетов и моделей «в покое» (AES-256-GCM) не реализовано | Частично |

## 3. Найденные в исходном коде проблемы (ветка `main`, коммит 3a58b5e)

Анализ выполнен вручную и инструментами КТ 3 (Bandit, правила Semgrep из `.semgrep/`).

| № | Где | Проблема | CWE | Исправление |
|---|---|---|---|---|
| 1 | `pipeline.py:358` | `torch.load()` без `weights_only=True` — загрузка подменённой модели выполняет произвольный код | CWE-502 | `security/model_integrity.load_verified_checkpoint()`: хэш + подпись, затем `weights_only=True` |
| 2 | `models/train.py:550` | Повторная загрузка лучшей модели с `weights_only=False` | CWE-502 | Тот же проверяемый путь загрузки |
| 3 | `utils/ablation.py:295` | `torch.load()` state_dict без `weights_only` | CWE-502 | `weights_only=True` |
| 4 | `data/Collect_Malware_Samples.py:53` | `extractall()` доверяет именам файлов в архиве (zip slip); образцы сохраняются в открытом виде | CWE-22, CWE-311 | Образец хранится как зашифрованный ZIP; `--extract` пишет `<sha256>.bin`, проверяет хэш и размер |
| 5 | `data/hybrid_downloader.py`, `data/data_pipeline.py`, `data/avast_cape_processor.py` | SHA-256 из внешнего API / имени файла используется как имя каталога без проверки | CWE-22 | `security.input_validation.sample_dir()` / `safe_child()` |
| 6 | `core/taint_approximator.py`, `core/differential_analyzer.py` | Отчёт CAPE (данные, созданные вредоносом) разбирается без проверки структуры: `KeyError` / `AttributeError`, неограниченный объём | CWE-20, CWE-400 | `security/report_sanitizer.py` перед любым извлечением признаков |
| 7 | `core/cape_client.py` | Токен API мог передаваться по HTTP на удалённый хост; нет настроек TLS | CWE-319, CWE-295 | Отказ без явного `ANTIVM_ALLOW_INSECURE_CAPE=1`; `CAPE_CA_BUNDLE`, клиентский сертификат |
| 8 | `pipeline.py`, `core/cape_client.py` | Файл отправляется на анализ без проверки типа и размера | CWE-20, CWE-400 | `security.input_validation.validate_sample_file()` |
| 9 | `pipeline.py` / `models/train.py` | Имена признаков берутся из отдельного незащищённого JSON (обучение его не сохраняло) — возможна подмена порядка признаков | CWE-345 | Имена признаков хранятся в контрольной точке под защитой манифеста; внешний файл обязан совпадать |
| 10 | `data/data_pipeline.py` | Ввод API-ключа через `input()` — ключ виден на экране | CWE-549 | `getpass.getpass()` |
| 11 | `pipeline.py` | Пустой набор отчётов → `StopIteration` | CWE-755 | Явная ошибка `ReportValidationError`, событие аудита |
| 12 | `data/avast_cape_processor.py:152` | Bandit HIGH: MD5 (используется только как seed) | — | `usedforsecurity=False` |

Результаты инструментов до и после:

| Проверка | `main` | `security/labs-1-3` |
|---|---|---|
| Bandit, HIGH | 1 | 0 |
| Bandit, MEDIUM и выше | 4 | 0 |
| Semgrep, правила проекта уровня ERROR | 4 (3 × `torch.load`, 1 × `extractall`) | 0 |
| pip-audit (зафиксированные версии) | — (версии не были зафиксированы) | 0 уязвимостей |

Попутно исправлена функциональная ошибка: при установленном `hdf5plugin`
(он есть в `requirements.txt`) обучение падало на создании HDF5
(`Compression filter "lz4" is unavailable`). Без этого исправления не работала бы КТ 6.
