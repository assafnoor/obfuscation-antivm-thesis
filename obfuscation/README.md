# Obfuscation part of the thesis (Chapters 2–3)

Code of the experiments in Chapter 3 of the master's thesis
«Исследование методов обфускации кода и подходов к их автоматизированному преодолению для анализа защищенного
программного обеспечения» (Mordovia State University, 02.04.02).

| Chapter | What | Where |
|---|---|---|
| 2 | Dataset of Tigress-obfuscated C functions: generation, metrics, validation, release tools | separate repository [`assafnoor/dobf-dataset`](https://github.com/assafnoor/dobf-dataset) (release 1.0.0, private pre-release) |
| 3, §3.1–3.9 | Effort of symbolic execution (KLEE 3.3) on the dataset: hypotheses H10–H11 | [`ch3_klee/`](ch3_klee) |
| 3, §3.10 | Detection of the applied transformation families (AO, F, EA, SP) from LLVM IR: H12–H13 | [`ch3_detect_remove/removal_33/tools/det/`](ch3_detect_remove/removal_33/tools/det), [`ch3_detect_remove/features_33/`](ch3_detect_remove/features_33) |
| 3, §3.11 | Detection-driven removal pipeline vs `opt -O2`: H14–H17 | [`ch3_detect_remove/`](ch3_detect_remove) |
| 1–3 | Builders of the thesis text (Word/PDF) | [`../thesis_build/`](../thesis_build) |

Every package below is copied **unchanged** from the archive that was frozen before it was used. The SHA-256 of
each archive was registered in the protocol before the corresponding data were used (Chapter 3, tables 20 and 30);
each package also carries its own `SHA256SUMS` or `FREEZE_33.sha256`.

## Protocols — `protocols/`

| File | Content | SHA-256 (start) |
|---|---|---|
| `PREREG_3.2b.md` | Protocol of the KLEE experiment (§0–§12), amendments A1–A5 are in the thesis text | `b512aa62` |
| `PREREG_3.3.md` | Protocol of detection and removal (§1–§11, amendment Т1) | `d9104bf8` |
| `PREREG_3.3_T2.md` | Amendment Т2 (§12): frozen design, tool hashes (Т2.13) | `46737c0f` |
| `PREREG_3.3_T3.md` | Amendment Т3 (§13): compatibility header for real layers, data, run scripts | `a3ccc7b5` |
| `FREEZE_33.sha256` | Hashes of all frozen detection/removal tools | `f8f6cd8c` |

The protocols are written in Arabic (working language of the project); the thesis text is in Russian.

## KLEE experiment — `ch3_klee/` (§3.1–3.9)

| Folder / file | Archive (SHA-256 start) | Role |
|---|---|---|
| `klee_install_3b/` | `klee_install_3b.zip` (`6c05fd8f`) | Build KLEE 3.3 (LLVM 18, Z3) from source; installation checks I1–I7; harness `harness_3b.c` (`7108ca6d`); runner `tools/inner_3b.py` (`c4993a48`); classifier `tools/install_checks_3b.py` (`509101ac`) |
| `tools/verify_release_3b.py` | — (`3f9145b6`) | Check release 1.0.0 files against the manifest |
| `drift_3b/`, `tools/drift_token_check.py` | `drift_3b.zip` | Re-generation drift check (297 samples) and the random-token check |
| `calib_3b/` | `calib_3b.zip` | Calibration stages A and B, τ by formula (8) |
| `tools/plan_3b.py`, `tools/select_3b.py` | — (`0f52dc9f`, `b07586dc`) | Budget rule and sample selection |
| `run_3b/` | `run_3b.zip` (version 2; `run_3b.py` `8ebba4e1`) | Measurements: prepare / run / status / finalize / pack |
| `analysis_3b/` | `analysis_3b.zip` | Registered analysis `analysis_3b.py` (`b39b5cf7`), independent cross-check `cross_3b.py` (`672f6561`), tests |
| `posthoc/` | — | Exploratory analyses E1–E7 (`explore_3b.py` `6772bf36`, `explore_3b_e5.py` `b560f122`, `explore_3b_e7.py` `ac417263`) and figure 8 (`fig_r_3b.py` `35747b7e`) |

Order of runs: thesis §3.4.1, listing 15. Hardware and versions: table 16.

## Detection and removal — `ch3_detect_remove/` (§3.10–3.11)

| Folder | Archive (SHA-256 start) | Role |
|---|---|---|
| `removal_33/` | `removal_33_kali.zip` (`4acfaa18`) | Frozen tools: `irfeat.cpp` (38 IR features), `deflat.cpp` (Flatten), `aoprune.cpp` + `ao_remove.py` (AddOpaque, observation-based), `spinline.cpp` (Split), `eatool.cpp` + `ea_simplify.py` + `gamba_server.py` (EncodeArithmetic, GAMBA + Z3), `pipeline33.py`, metrics `m1check.py`/`m4.py`, analysis `removal_analyze.py` and cross-check `removal_xcheck.py`; detection in `tools/det/` (`build_features.py`, `labels33.py`, `detect33.py`, `xcheck33.py`); demo acceptance check `run_demo_check_33.sh` |
| `features_33/` | `features_33_kali.zip` (`6fba05e7`) | Feature extraction for all 13,174 rows; `glue/gcc_compat.h` (`ff4a3675`, listing 18) for Coreutils/SQLite |
| `removal_runs_33/` | `removal_runs_33.zip` (`e3167c1b`) | Run lists and runner for confirm (pred / oracle / O2), stability and pilot |
| `passthrough/` | — | Regeneration of the Tigress pass-through outputs (`pt_regen_33.sh`); equivalence check is `removal_33/tools/src/pt_equiv.py` |
| `posthoc/` | — | Written after the runs, before computing results: `stability_analyze_33.py` (`ea055d11`, §3.11.7), `pilot_oracle_as_pred_33.py` (`c800d5b8`, §3.11.8) |

How to build and run on the analysis VM: `removal_33/README_removal_33.md`, `features_33/README_features_33.md`,
`removal_runs_33/README_removal_runs_33.md`. External dependencies: LLVM/clang 18, Python 3 with z3-solver,
scikit-learn, numpy, scipy; GAMBA at revision `96691c0f` (https://github.com/DenuvoSoftwareSolutions/GAMBA).

Some exploratory numbers of §3.10.5, §3.11.6 and §3.11.8 (breakdown of failures, BoolSize of origins) were computed
interactively from the run outputs and are not packaged as scripts; they are marked «поисковый анализ» in the text.

## Not in this repository

- Samples, release archives and run outputs (gigabytes; the release is `dobf-outputs-*-1.0.0.tar.zst` of `dobf-dataset`).
- Tigress 4.2.1 and KLEE binaries (built or obtained separately; Tigress is distributed by its authors).
- The trained model `model_pilot.pkl` (`38770a00`) and result archives — reproducible from the code and the release.

---

**بالعربي:** كود الفصل 3 (تجربة KLEE، والكشف، والإزالة) كما جُمِّد قبل استعماله، مع البروتوكولات وبصماتها. كود الفصل 2 (بناء الداتاسيت) في مستودع `dobf-dataset`. وبُناة نص الأطروحة في `thesis_build/`.
