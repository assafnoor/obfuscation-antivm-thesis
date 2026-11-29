# 1. Генерация исходных программ и фильтр корректности (виртуальная машина)
python3 tools/validate_generated.py --structure s07 --seeds 9 10 11 12 13 14 15 \
    --boolsize 1 --out-root validation_runs_full --report reports_full/s07_b1.json
python3 tools/generate_one.py --extras --structure x1 --seed 9 --boolsize 1 \
    --out validation_runs_full/x1_seed9_b1
bash tools/run21_confirm.sh batch 16 17 18 19     # пополнение пула (пакет A)
bash tools/run21_confirm.sh verify                # повторная генерация seed 14
# 2. Отбор исходных программ и функций (среда анализа)
python3 select_pilot.py                           # -> selection_pilot.json
python3 -I analysis/select_coreutils.py cu_work/screen   # -> selection_coreutils.json
# 3. Обфускация, измерение, проверка эквивалентности (виртуальная машина)
bash tools/run32a.sh pilot                        # 160 программ x 33 сценария
bash tools/run32a.sh confirm                      # 180 программ x 33 сценария
python3 tools/coreutils_layer.py build --tarball coreutils-9.10.tar.xz --work cu_work
python3 tools/coreutils_layer.py screen --work cu_work
python3 tools/coreutils_layer.py obfuscate --work cu_work \
    --selection selection_coreutils.json
python3 tools/large_layer.py build --src <каталог amalgamation> --work lrg_work
python3 tools/large_layer.py screen --work lrg_work --cases config/sqlite_cases.json
python3 tools/large_layer.py select --work lrg_work --out-sel selection_large.json
python3 tools/large_layer.py obfuscate --work lrg_work \
    --selection selection_large.json --cases config/sqlite_cases.json
# 4. Анализ и метаданные (среда анализа), воспроизводимость (виртуальная машина)
python3 -I analysis/pilot_analyze.py samples_pilot selection_pilot.json analysis out
python3 tests/validate.py metadata/samples/synthetic/*/meta.json
bash p4_run.sh <конвейер> coreutils-9.10.tar.xz \
    sqlite-amalgamation-3540100.zip <каталог метаданных>
