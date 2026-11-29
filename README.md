# CS6215 Course Project: Symbolic vs. Neuro-Symbolic Taint Analysis

Comparative study of a symbolic static-analysis baseline (Tai-e taint
analysis) against a self-designed neuro-symbolic analyzer (Tai-e
candidate enumeration + LLM adjudication + symbolic grounding
verification) on the same subjects: a stratified sample of the OWASP
BenchmarkJava suite for four injection vulnerabilities (CWE-89 SQL
injection, CWE-79 XSS, CWE-22 path traversal, CWE-78 command
injection).

## Design (summary)

All systems are scored on the same subjects (see Results). The
baseline and the neuro-symbolic systems share one fixed Tai-e
configuration (`configs/taint-config.yml`); only the adjudication
step differs.

- **B0 — baseline:** Tai-e taint analysis with one fixed
  configuration for all subjects (59 sources / 120 sinks / 8
  transfers, plus Tai-e's 138 string transfers; call-site mode;
  entry points are `doGet`/`doPost` of `HttpServlet` subclasses).
  Sanitizers are deliberately not modelled, so the baseline
  over-approximates.
- **N1 — main neuro-symbolic solution:** Tai-e enumerates candidate
  taint flows; an LLM adjudicates each flow with the flow facts plus
  a minimal code slice (`prompts/adjudicate.md`, rules 1–8); a
  symbolic grounding checker (`src/grounding_check.py`) verifies the
  LLM's cited sanitizer/constant evidence against the slice, and
  unverifiable `FP` claims fall back to the baseline verdict.
- **N0 — ablation, "no flow facts":** the same LLM on the same
  slices with the FLOW FACTS block removed (`--no-flow-facts`), to
  test what the flow facts contribute. (The name "LLM alone" was
  dropped: the flows and slices still come from Tai-e.)
- **N2 — ablation:** N1 outputs with the grounding check disabled
  (no extra LLM calls), to test what the grounding check
  contributes.
- **N3 — extension, slice enrichment:** the slice builder also
  includes the definitions of any class fields the slice references,
  to a fixed point (e.g. `Utils.TESTFILES_DIR` and the `USERDIR` it
  is built from), so the adjudicator can cite a constant defined in
  another file. The prompt gains rule 8 (field definitions; cite the
  file name when the evidence is in another file) and the grounding
  checker resolves such citations within the named file's sections
  (evidence `"file"`).
- **G1 — model swap:** the N1 pipeline with a different
  adjudication model, `gpt-oss-120b` (OpenAI's open-weight 120B
  reasoning model, reasoning effort `medium`, free via SoCLaaS).
  Same slices and prompt as N1.
- **G2 — model swap, no grounding:** G1 with the grounding check
  disabled.

Evaluation: precision/recall/F1 per CWE and overall
(`scripts/score.py`), FP-reduction vs. TP-loss, abstention and
grounding-failure rates, plus qualitative analysis of representative
successes, failures, and negative results. Scoring is case-level: a
case is predicted vulnerable iff at least one app flow remains
flagged.

## Results

### Main sample — 240 cases, seed 42 (656 app flows)

| System | P | R | F1 | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|
| B0 Tai-e | 0.580 | 0.758 | 0.657 | 91 | 66 | 29 | 54 |
| N0 no flow facts | 0.608 | 0.750 | 0.672 | 90 | 58 | 30 | 62 |
| N1 Tai-e+LLM+grounding | 0.603 | 0.758 | 0.672 | 91 | 60 | 29 | 60 |
| N2 N1, no grounding | 0.599 | 0.733 | 0.659 | 88 | 59 | 32 | 61 |
| N3 enriched slices | 0.597 | 0.742 | 0.662 | 89 | 60 | 31 | 60 |
| G1 gpt-oss + grounding | 0.632 | 0.758 | **0.689** | 91 | 53 | 29 | 67 |
| G2 gpt-oss, no grounding | 0.635 | 0.725 | 0.677 | 87 | 50 | 33 | 70 |

### Held-out — 80 fresh cases, seed 43 (188 app flows)

| System | P | R | F1 | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|
| B0 Tai-e | 0.605 | 0.650 | 0.627 | 26 | 17 | 14 | 23 |
| N1 Tai-e+LLM+grounding | 0.619 | 0.650 | 0.634 | 26 | 16 | 14 | 24 |
| N2 N1, no grounding | 0.650 | 0.650 | **0.650** | 26 | 14 | 14 | 26 |
| G1 gpt-oss + grounding | 0.629 | 0.550 | 0.587 | 22 | 13 | 18 | 27 |
| G2 gpt-oss, no grounding | 0.667 | 0.550 | 0.603 | 22 | 11 | 18 | 29 |


## Repository layout

```text
README.md                  This file
PILOT.md                   8-case pilot log (config debugging, grounding fixes)
SMOKE_TEST.md              Dated setup/smoke-test log with evidence
configs/
  taint-config.yml         Fixed Tai-e taint configuration (59 sources / 120 sinks / 8 transfers)
  taint-string-transfers.yml
prompts/
  adjudicate.md            LLM adjudication prompt + JSON schema + rules 1-8
scripts/
  run_taie.sh              Tai-e runner wrapper (single case)
  run_taie_batch.sh        Tai-e batch runner (--cases-csv, --log-dir, --resume)
  sample_cases.py          Stratified sampling from ground truth (seed 42, 240 cases)
  sample_heldout.py        Held-out sampling: 80 cases, seed 43, disjoint from the main sample
  extract_app_flows.py     App flows from Tai-e logs (sink class in org.owasp.benchmark)
  build_slices.py          Minimal code slices per flow (+ N3 field definitions)
  llm_adjudicate.py        LLM adjudication (--model, --base-url, --no-flow-facts, --reasoning-effort)
  apply_grounding.py       Grounding check + predictions CSVs for B0 / N1 / N2 (and G1 / G2)
  score.py                 Precision/recall/F1 scoring (case-level)
src/
  BenchmarkEntryPointPlugin.java   Tai-e plugin: doGet/doPost of HttpServlet subclasses as entry points
  grounding_check.py       Symbolic grounding checker (cite-and-verify)
plugin-classes/
  cs6215/BenchmarkEntryPointPlugin.class   Compiled entry-point plugin
taie-release/
  tai-e-all-0.5.4.jar      Tai-e 0.5.4 release jar (30 MB); already in the
                           repository, no download needed.
benchmarkjava/             OWASP BenchmarkJava checkout; fetched by Setup step 4 below.
examples/
  toy_slice.java           Toy slice for the grounding checker
  toy_judgement_*.json     Toy LLM judgements (pass / fail / no evidence)
data/
  expectedresults-1.2.csv  OWASP BenchmarkJava v1.2 ground truth (2,740 cases)
  sample_seed42.csv        Stratified sample: 240 cases, seed 42 (30 vuln + 30 safe per CWE)
  sample_heldout_seed43.csv  Held-out sample: 80 cases, seed 43 (10 vuln + 10 safe per CWE)
  flows.json               656 app flows, main sample (from output/batch)
  flows_heldout.json       188 app flows, held-out (from logs-heldout)
  llm_input.json           N1/N0/N2 slices, main sample
  llm_input_n3.json        N3 enriched slices, main sample
  llm_input_heldout.json   Slices, held-out
  llm_output.jsonl         qwen N1 adjudication, main sample
  llm_output_n0.jsonl      qwen N0 adjudication (no flow facts)
  llm_output_n3.jsonl      qwen N3 adjudication (enriched slices)
  llm_output_gptoss.jsonl  gpt-oss G1/G2 adjudication, main sample
  llm_output_heldout.jsonl qwen held-out adjudication
  grounded*.jsonl          Grounding results per run
  predictions_*.csv        Case-level predictions per system (B0/N0/N1/N2/N3/G1/G2, main + held-out)
  pilot_llm_input.json, pilot_llm_output*.jsonl   Pilot adjudication fixtures
  example_predictions.csv  Synthetic predictions for the scoring example
output/
  batch/                   Tai-e logs for the main 240-case batch (+ batch-summary.tsv)
  batch.log                Batch driver log
  taie-pilot-*             Tai-e logs for the 8-case pilot
logs-heldout/
  batch-summary.tsv        Held-out batch summary (80 cases)
  taie-BenchmarkTest*/     Tai-e logs for the held-out 80-case batch
```

## Prerequisites

- JDK 17+ and Maven 3.8+ (for the BenchmarkJava build).
- Python 3.10+ (standard library only; no third-party packages).
- A SoCLaaS API key for the LLM runs (see "LLM access").

## Setup (commands verified 2026-11-18 on Ubuntu 24.04; BenchmarkJava compile verified 2026-11-24)

```bash
# 1. JDK 17 + Maven (apt; versions observed: OpenJDK 17.0.21, Maven 3.8.7)
sudo apt-get update
sudo apt-get install -y openjdk-17-jdk maven
java -version && mvn -version

# 2. Tai-e 0.5.4 release jar — already in this repository at
#    taie-release/tai-e-all-0.5.4.jar.
#    Only if it is missing, download it (README-recommended way to obtain runnable Tai-e):
mkdir -p taie-release && cd taie-release  # from the repo root
curl -sL -o tai-e-all-0.5.4.jar \
  https://github.com/pascal-lab/Tai-e/releases/download/v0.5.4/tai-e-all-0.5.4.jar
java -jar tai-e-all-0.5.4.jar -h   # should print Tai-e usage
cd ..  # back to the repo root

# 3. Tai-e sources (for configuration reference and docs; shallow, no submodules)
git clone --depth 1 --no-recurse-submodules https://github.com/pascal-lab/Tai-e taie

# 4. OWASP BenchmarkJava (ground truth + subjects)
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava benchmarkjava
```

Notes:

- Building Tai-e from source with the Gradle wrapper was **not**
  verified in the setup VM (Gradle daemon IPC failed in that sandbox;
  see `SMOKE_TEST.md`). The release jar is the pinned baseline
  artifact for this project; building from source on a normal machine
  should follow Tai-e's README (`./gradlew fatJar`).
- The large `java-benchmarks` submodule is **not** needed when Tai-e is
  given `--jre-dir <JDK>` (verified). `scripts/run_taie.sh` does this.
- `mvn compile` of BenchmarkJava must run on a machine with direct
  internet access (see `SMOKE_TEST.md`). The project targets Java 8
  (`<java.target>8</java.target>` in its `pom.xml`), which JDK 17
  supports via `--release 8`.

## Reproduction steps

```bash
# 0. Verify the scaffold pieces (no Java / network needed)
python3 scripts/sample_cases.py --csv data/expectedresults-1.2.csv \
    --cwes 89,79,22,78 --per-cwe 60 --seed 42 --output /tmp/sample-check.csv
python3 scripts/score.py --predictions data/example_predictions.csv \
    --ground-truth data/expectedresults-1.2.csv --cases data/example_predictions.csv
python3 src/grounding_check.py --slice examples/toy_slice.java \
    --judgement examples/toy_judgement_fp_pass.json --baseline flagged

# 1. Compile BenchmarkJava (direct internet required; verified 2026-11-24)
cd benchmarkjava && mvn -B -DskipTests compile
mvn -B dependency:build-classpath -Dmdep.outputFile=/tmp/bench-cp.txt
export CP="benchmarkjava/target/classes:$(cat /tmp/bench-cp.txt)"
cd ..

# 2. Compile the entry-point plugin, run the 240-case Tai-e batch
#    (see PILOT.md for the 8-case pilot and the fixed configuration:
#    --heap 4g, --pta-opts "reflection-inference:null", no only-app).
javac -cp taie-release/tai-e-all-0.5.4.jar \
    -d plugin-classes src/BenchmarkEntryPointPlugin.java
nohup scripts/run_taie_batch.sh --log-dir output/batch \
    > output/batch.log 2>&1 &
#    ~2h for 240 cases; progress: grep -l "Detected" output/batch/taie-*.log | wc -l

# 3. Extract app flows, build slices, run LLM adjudication
python3 scripts/extract_app_flows.py --log-dir output/batch \
    --cases-csv data/sample_seed42.csv --out data/flows.json
python3 scripts/build_slices.py --flows data/flows.json \
    --src-root benchmarkjava/src/main/java --out data/llm_input.json
set -a; source soclaas.env; set +a   # key only in SOCLAAS_API_KEY env
python3 scripts/llm_adjudicate.py --model qwen3-coder-next \
    --input data/llm_input.json --output data/llm_output.jsonl

# 4. Apply the grounding checker and score B0 / N1 / N2
python3 scripts/apply_grounding.py --llm-input data/llm_input.json \
    --llm-output data/llm_output.jsonl --flows data/flows.json \
    --cases-csv data/sample_seed42.csv --grounded-out data/grounded.jsonl \
    --pred-n1 data/predictions_n1.csv --pred-n2 data/predictions_n2.csv \
    --pred-b0 data/predictions_b0.csv
python3 scripts/score.py --predictions data/predictions_b0.csv \
    --ground-truth data/sample_seed42.csv
python3 scripts/score.py --predictions data/predictions_n1.csv \
    --ground-truth data/sample_seed42.csv
python3 scripts/score.py --predictions data/predictions_n2.csv \
    --ground-truth data/sample_seed42.csv

# 5. Ablation N0 (no flow facts) — same slices, no FLOW FACTS block;
#    --no-flow-facts omits it.
python3 scripts/llm_adjudicate.py --model qwen3-coder-next --no-flow-facts \
    --input data/llm_input.json --output data/llm_output_n0.jsonl
#    (score N0 by feeding data/llm_output_n0.jsonl through step 4 with
#    --llm-output data/llm_output_n0.jsonl and a distinct --grounded-out)

# 6. N3 slice enrichment (added after the N1/N0 analysis): the slice
#    builder also includes the definitions of any class fields the
#    slice references, to a fixed point (e.g. Utils.TESTFILES_DIR and
#    the USERDIR it is built from), so the adjudicator can cite a
#    constant defined in another file. The prompt gains rule 8
#    (field definitions; cite the file name when the evidence is in
#    another file) and the grounding checker resolves such citations
#    within the named file's sections (evidence "file").
python3 scripts/build_slices.py --flows data/flows.json \
    --src-root benchmarkjava/src/main/java --out data/llm_input_n3.json
python3 scripts/llm_adjudicate.py --model qwen3-coder-next \
    --input data/llm_input_n3.json --output data/llm_output_n3.jsonl
python3 scripts/apply_grounding.py --llm-input data/llm_input_n3.json \
    --llm-output data/llm_output_n3.jsonl --flows data/flows.json \
    --cases-csv data/sample_seed42.csv --grounded-out data/grounded_n3.jsonl \
    --pred-n1 data/predictions_n3.csv --pred-n2 data/predictions_n3_noground.csv \
    --pred-b0 data/predictions_b0.csv
python3 scripts/score.py --predictions data/predictions_n3.csv \
    --ground-truth data/sample_seed42.csv

# 7. Held-out validation (80 fresh cases, seed 43, disjoint from the
#    main sample): sample, run the Tai-e batch into logs-heldout, then
#    extract / build slices / adjudicate / ground / score with the
#    held-out files. Same pipeline as steps 2-4, unchanged.
python3 scripts/sample_heldout.py --seed 43 --vuln-per-cwe 10 --safe-per-cwe 10 \
    --ground-truth data/expectedresults-1.2.csv --exclude data/sample_seed42.csv \
    --out data/sample_heldout_seed43.csv
nohup scripts/run_taie_batch.sh --cases-csv data/sample_heldout_seed43.csv \
    --log-dir logs-heldout > logs-heldout-batch.log 2>&1 &
#    ~35 min for 80 cases
python3 scripts/extract_app_flows.py --log-dir logs-heldout \
    --cases-csv data/sample_heldout_seed43.csv --out data/flows_heldout.json
python3 scripts/build_slices.py --flows data/flows_heldout.json \
    --src-root benchmarkjava/src/main/java --out data/llm_input_heldout.json
python3 scripts/llm_adjudicate.py --model qwen3-coder-next \
    --input data/llm_input_heldout.json --output data/llm_output_heldout.jsonl
python3 scripts/apply_grounding.py --llm-input data/llm_input_heldout.json \
    --llm-output data/llm_output_heldout.jsonl --flows data/flows_heldout.json \
    --cases-csv data/sample_heldout_seed43.csv --grounded-out data/grounded_heldout.jsonl \
    --pred-n1 data/predictions_heldout.csv --pred-n2 data/predictions_heldout_noground.csv \
    --pred-b0 data/predictions_heldout_b0.csv
python3 scripts/score.py --predictions data/predictions_heldout.csv \
    --ground-truth data/sample_heldout_seed43.csv
python3 scripts/score.py --predictions data/predictions_heldout_noground.csv \
    --ground-truth data/sample_heldout_seed43.csv
python3 scripts/score.py --predictions data/predictions_heldout_b0.csv \
    --ground-truth data/sample_heldout_seed43.csv

# 8. Model swap (gpt-oss-120b): same slices and prompt as N1, only the
#    model changes. Reasoning effort medium; free via SoCLaaS.
#    Main sample (G1 = grounded, G2 = no grounding):
python3 scripts/llm_adjudicate.py --model gpt-oss-120b --reasoning-effort medium \
    --input data/llm_input.json --output data/llm_output_gptoss.jsonl
python3 scripts/apply_grounding.py --llm-input data/llm_input.json \
    --llm-output data/llm_output_gptoss.jsonl --flows data/flows.json \
    --cases-csv data/sample_seed42.csv --grounded-out data/grounded_gptoss.jsonl \
    --pred-n1 data/predictions_gptoss.csv --pred-n2 data/predictions_gptoss_noground.csv \
    --pred-b0 data/predictions_b0.csv
python3 scripts/score.py --predictions data/predictions_gptoss.csv \
    --ground-truth data/sample_seed42.csv
python3 scripts/score.py --predictions data/predictions_gptoss_noground.csv \
    --ground-truth data/sample_seed42.csv
#    Held-out (same, on the held-out slices):
python3 scripts/llm_adjudicate.py --model gpt-oss-120b --reasoning-effort medium \
    --input data/llm_input_heldout.json --output data/llm_output_gptoss_heldout.jsonl
python3 scripts/apply_grounding.py --llm-input data/llm_input_heldout.json \
    --llm-output data/llm_output_gptoss_heldout.jsonl --flows data/flows_heldout.json \
    --cases-csv data/sample_heldout_seed43.csv --grounded-out data/grounded_gptoss_heldout.jsonl \
    --pred-n1 data/predictions_gptoss_heldout.csv --pred-n2 data/predictions_gptoss_heldout_noground.csv \
    --pred-b0 data/predictions_heldout_b0.csv
python3 scripts/score.py --predictions data/predictions_gptoss_heldout.csv \
    --ground-truth data/sample_heldout_seed43.csv
python3 scripts/score.py --predictions data/predictions_gptoss_heldout_noground.csv \
    --ground-truth data/sample_heldout_seed43.csv
```

The Tai-e batch (step 2) and the extract/slice/LLM tooling (steps 3-4)
are verified; the full 240-case run is complete (656 app flows).
The grounding batch driver (`scripts/apply_grounding.py`) was verified
end-to-end on the 5-flow pilot data 2026-11-24 (2 TP -> flagged, 3 FP
-> cleared; N1 P/R/F1 = 1.0 on the 4 pilot cases vs B0 0.33/0.50/0.40).
The N3 slice enrichment was verified the same day on the pilot slices:
the `Utils.<clinit>` flows now include the `TESTFILES_DIR` (line 67)
and `USERDIR` (line 64) definitions, and a constant citation to line
67 with `"file": "Utils.java"` passes grounding, while the same
citation without the file hint fails (it resolves to the sink file's
line 67).

## LLM access

The LLM harness reads its key **only** from the
`SOCLAAS_API_KEY` environment variable. SoCLaaS details:

- Portal (key creation; requires the NUS network or VPN):
  <https://soclaas-portal.comp.nus.edu.sg>
- API base URL (OpenAI-compatible):
  `https://soclaas-api.comp.nus.edu.sg/v1`
- Models used:
  `qwen3-coder-next` (main model, temperature 0) and `gpt-oss-120b`
  (reasoning effort `medium`).
- List available models with `GET /v1/models` using the key; record
  the exact model ID used for every scored run.

## Data provenance

- `data/expectedresults-1.2.csv`: copied verbatim from the
  OWASP-Benchmark/BenchmarkJava repository (v1.2 ground truth).
  Per-CWE counts verified 2026-11-18: CWE-89: 272 vuln / 232 safe;
  CWE-79: 246 / 209; CWE-22: 133 / 135; CWE-78: 126 / 125.
- `data/sample_seed42.csv`: generated by `scripts/sample_cases.py`
  (seed 42, 60 per CWE, balanced). Regenerating with the same seed
  reproduces the file exactly.
- `data/sample_heldout_seed43.csv`: generated by
  `scripts/sample_heldout.py` (seed 43, 10 vuln + 10 safe per CWE,
  excluding every case in `data/sample_seed42.csv`). Regenerating
  with the same seed reproduces the file exactly.
- `data/flows.json`, `data/flows_heldout.json`: extracted from the
  Tai-e logs in `output/batch/` and `logs-heldout/` with
  `scripts/extract_app_flows.py`.
- `data/llm_output*.jsonl`, `data/grounded*.jsonl`,
  `data/predictions_*.csv`: outputs of the adjudication, grounding,
  and scoring steps above; the predictions CSVs reproduce the scores
  in Results.

## Citation

Tai-e: Tian Tan and Yue Li. "Tai-e: A Developer-Friendly Static
Analysis Framework for Java by Harnessing the Good Designs of
Classics." ISSTA 2023. <https://github.com/pascal-lab/Tai-e>
