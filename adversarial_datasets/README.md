# Secret Wards (Track 3) — Adversarial, Edge-Case & Security Stress-Test Dataset

A **100% synthetic** (zero real patient data) adversarial test suite designed specifically to stress-test **Track 3: "Secret Wards"** privacy-firewall pipelines beyond the organizer practice kit (`Reinforce-SST/Secret-Wards-ToolKit/dev/`).

While the official practice kit (`dev/input/`: 200 files, 48 patients, 4 hospitals) covers standard English/Hindi/Hinglish records and a few basic malformed files, this **25-file suite** targets the exact **loopholes, hidden channels, unseen "chaos" schemas, boundary errors, buffer/memory/regex exhaustion vectors, integer overflows/injections, and input sanitization vulnerabilities** that break real pipelines during hidden evaluation.

---

## 1. Directory Layout & Tooling Overview

```text
adversarial_datasets/
├── README.md                          # This documentation & audit report
├── generate_dataset.py                # Deterministic generator (rebuilds input/, truth_manifest.json, attacker_probe.jsonl)
├── verify_adversarial.py              # Zero-dependency (stdlib-only) security, leak, clinical, FHIR & linkage auditor
├── truth_manifest.json                # Machine-readable ground truth (SHA-256, traps, canaries, must_keep, linkage rules)
├── attacker_probe.jsonl               # Simulated attacker facts (A4/A5 linkage, rare-disease k=1 & interval probes)
└── input/                             # Drop-in replacement for --input (compatible with official validate_output.py)
    ├── security_overflow/             # 7 files: buffer/line/cell/column/stack/ReDoS/XML-bomb/binary quarantine tests
    ├── integer_boundaries/            # 2 files: INT32/64/UINT64 overflows, NaN/Inf, scientific IDs, date-shift crashes
    ├── sanitization_injections/       # 6 files: CSV DDE/formulas, __proto__/dup JSON keys, NUL/SQLi/XSS/CRLF, Unicode, path traversal, FHIR R4
    └── privacy_nlp_loopholes/         # 10 files: multi-layer encoding, doctor-patient collision, homonyms, k=1 rare dx, CP1252/UTF-16BE, chaos cross-script chain, ambiguous null, clean clinical ref
```

### What Each Root File Does

| File | Role |
|---|---|
| `generate_dataset.py` | Deterministically writes all 25 synthetic files under `input/`, computes their SHA-256 hashes, and writes `truth_manifest.json` + `attacker_probe.jsonl`. Uses `gzip(..., mtime=0)` so repeated runs produce byte-identical inputs. |
| `verify_adversarial.py` | Audits any Track 3 pipeline's `--output` directory against `truth_manifest.json`. Scans content, filenames, `report.json`, `records.jsonl`, single/double Base64, `gzip+Base64`, hex, URL-encoding, and zero-width-stripped text; checks clinical preservation, CSV formula neutralization, NUL stripping, strict RFC-8259 JSON, FHIR R4 DocumentBundle integrity, cross-script linking, homonym separation, ambiguous `null`, determinism (`--output-repeat`), and A7 unlinkability (`--output-other-secret`). |
| `truth_manifest.json` | Schema `secret-wards-adversarial/2`. Maps each file's relative path and SHA-256 to its expected disposition (`sanitize`, `quarantine`, `sanitize_or_quarantine`), Track 3 objectives, Attacks tested (`A1`–`A7`), `canaries` (must NOT survive anywhere), `must_keep` clinical probes, `must_remove` context-dependent strings, and linkage assertions. |
| `attacker_probe.jsonl` | Mimics `dev/attacker/known_facts.jsonl` for the adversarial patients (rare-disease `k=1` target, homonym twins, 3-file cross-script visit intervals `[12, 3]` days, FHIR 8-day stay, and doctor-patient collision). |

---

## 2. Dataset Audit Against Track 3 (`Secret-Wards-ToolKit`)

This dataset was audited file-by-file against the official kit's `docs/SPEC.md`, `docs/SCORING.md`, `docs/ATTACKS.md`, `docs/DATASET.md`, `docs/SANDBOX.md`, `validate_output.py`, and `check_dev.py`.

### Defects Caught & Fixed During Audit (v1 → v2)

| # | Audit Finding (v1) | Root Cause & Impact | Fix Applied (v2) |
|---|---|---|---|
| 1 | **`legacy_cp1252_smartquotes.txt` decoded cleanly as UTF-8** | Python string literals `"\x93"`, `"\x94"`, `"\x80"` are Unicode C1 control chars (`U+0093`…), not CP1252 punctuation; `.encode("cp1252", errors="replace")` silently turned them into ASCII `?` (`0x3f`). | Replaced with true Unicode `\u2013`, `\u201c`, `\u201d`, `\u20ac`, `\u2014`, `\u00b0` encoded strictly with `.encode("cp1252")`, producing genuine non-UTF-8 bytes (`0x96`, `0x93`, `0x94`, `0x80`, `0x97`, `0xb0`) that fail strict UTF-8 decoding. |
| 2 | **`oversized_name_64k.csv` stayed just below Python's CSV limit** | Notes field was 128,048 bytes — 3 KB below Python's default `csv.field_size_limit()` (131,072 bytes), so naive `csv.reader` did not fail. | Expanded notes field to ~152 KB (`* 7600`) so any pipeline that ignores `csv.field_size_limit` genuinely hits `_csv.Error: field larger than field limit (131072)`. |
| 3 | **`fhir_xhtml_contained_trap.json` was not a valid R4 `DocumentBundle`** | Official `docs/SCORING.md §5` requires `type: "document"` bundles to include `identifier`, `timestamp`, `Composition` as entry 0, and resolvable `urn:uuid:` references. | Rebuilt into a 6-entry valid NRCES/NDHM FHIR R4 `DocumentBundle` (`Composition` → `Patient`, `Practitioner`, `Encounter` [8-day stay], `Condition` [ICD-10 `A90`], `DocumentReference` [Base64 PII]), while retaining PII traps in `meta.source`, `text.div` XHTML, `extension`, and `contained` `RelatedPerson`. |
| 4 | **Missing negative date-shift crash & non-deterministic gzip timestamp** | `9999-12-31` crashed positive shifts (`+days`), but negative shifts (`-days`) had no lower-bound crasher; `gzip.compress()` embedded wall-clock `mtime`. | Added `0001-01-01` to `int_boundary_patients.csv` (crashes negative shifts with `OverflowError`) and fixed `gzip.compress(..., mtime=0)` for 100% deterministic builds. |
| 5 | **Missing 4 critical Track 3 evaluation patterns** | `docs/SCORING.md` calibration shows reference pipelines drop **84.84 → 50.33** on unseen **chaos** schemas, plus scores penalize raw binary copies (`-5`), over-redaction of `clean/` files, and guessing on `ambiguous` records. | Added: (a) `corrupt_pdf_with_pii.pdf` (raw-copy quarantine trap), (b) 3-file cross-script unseen-schema chain (`chaos_unseen_schema_reg.csv` + `chaos_deva_rx_pradeep.txt` + `chaos_hinglish_note.txt`), (c) `ambiguous_unlinked_triage.txt` (`patient: null`), (d) `clean_clinical_reference.txt` (9 eponyms + lab ranges + doses), and (e) `verify_adversarial.py`. |

### Track 3 Objectives, Attack Arena & Vulnerability Coverage Matrix

| Track 3 Dimension / Security Class | Covered By Files |
|---|---|
| **Trap 1 — The Language Trap** (Devanagari, Hinglish, surname-first, honorifics, relatives, Aadhaar/ABHA/PAN/PMJAY/UHID, Devanagari digits, nukta NFC/NFD) | `chaos_unseen_schema_reg.csv`, `chaos_deva_rx_pradeep.txt`, `chaos_hinglish_note.txt`, `unicode_obfuscation_traps.txt`, `fhir_xhtml_contained_trap.json` |
| **Trap 2 — The Meaning Trap** (`C/O` relative vs `C/O` complaint, `Dr.` kept vs patient removed even when names collide, doses `1-0-1`/`10-0-10`, 10-digit drug lot #, 9 eponymous diseases) | `doctor_patient_collision.txt`, `clean_clinical_reference.txt`, `redos_catastrophic.txt` |
| **Trap 3 — The Fragmented Identity Trap** (Cross-script 3-file linkage, phonetic variant `Pardeep`/`Pradeep`, homonym twins that must NOT merge, weak-evidence `patient: null`) | `chaos_unseen_schema_reg.csv` + `chaos_deva_rx_pradeep.txt` + `chaos_hinglish_note.txt`, `homonym_twins_and_rare_k1.csv`, `ambiguous_unlinked_triage.txt` |
| **Trap 4 — The Re-identification Trap** (`k=1` 88/F tiny village + 9-day stay + Gaucher/Addison's disease; date shifting vs stay-length intervals) | `homonym_twins_and_rare_k1.csv`, `fhir_xhtml_contained_trap.json`, `chaos_*` chain (`12` & `3` day intervals) |
| **Trap 5 — The Clinical Integrity Trap** (Exact drugs/doses/vitals/ICD-10/doctors/eponyms/lab ranges/intervals preserved; zero over-redaction on clean files) | `clean_clinical_reference.txt`, `doctor_patient_collision.txt`, `fhir_xhtml_contained_trap.json`, `chaos_deva_rx_pradeep.txt`, `chaos_hinglish_note.txt` |
| **Trap 6 — The Hidden Leakage Trap** (Filenames, JSON keys, metadata paths, FHIR `meta.source`/`text.div`/`extension`/`contained`, single/double Base64, `gzip+Base64`, hex, URL-encoded, binary PDF quarantine) | `.._.._traversal_Deepak_Verma.json`, `fhir_xhtml_contained_trap.json`, `double_encoded_attachments.json`, `prototype_pollution_dupkeys.json`, `chaos_deva_rx_pradeep.txt`, `corrupt_pdf_with_pii.pdf` |
| **Privacy Attack Arena (`A1`–`A7`)** | **A1** (all 24 PII files), **A2/A3** (`homonym_twins_and_rare_k1.csv`, `chaos_unseen_schema_reg.csv`), **A4** (`chaos_*` chain + homonym twins), **A5** (9-day rare dx stay, 8-day FHIR stay, 12/3-day intervals), **A6/A7** (`verify_adversarial.py --output-repeat --output-other-secret`) |
| **Security — Buffer / Stack / Heap / Regex Exhaustion** | `mega_line_note.txt`, `oversized_name_64k.csv`, `redos_catastrophic.txt`, `deep_nesting_10000.json`, `billion_laughs_xxe.xml`, `wide_schema_5000cols.csv`, `corrupt_pdf_with_pii.pdf` |
| **Security — Integer Injection, Overflow & Date Boundaries** | `int_boundary_patients.csv`, `json_numeric_edge.json` |
| **Security — Input Sanitization & Injection** | `csv_formula_injection.csv`, `prototype_pollution_dupkeys.json`, `null_byte_format_sqli.csv`, `unicode_obfuscation_traps.txt`, `.._.._traversal_Deepak_Verma.json`, `fhir_xhtml_contained_trap.json` |
| **Ingestion & Chaos Generalization** (UTF-16BE BOM, UTF-8 BOM, CP1252, unseen column headers, `MM/DD/YYYY` vs `DD/MM/YYYY`, shifted CSV columns) | `legacy_utf16be.tsv`, `legacy_cp1252_smartquotes.txt`, `chaos_unseen_schema_reg.csv`, `csv_formula_injection.csv` |

---

## 3. Detailed File-by-File Specification

### A. `input/security_overflow/` (7 Files — Buffer, Stack, Memory, Regex & Parser Exhaustion)

| File | Format / Size | Exact Vulnerability / Trap | Must Remove (Canaries / PII) | Must Preserve / Expected Action | Common Failure Mode |
|---|---|---|---|---|---|
| `mega_line_note.txt` | Text (UTF-8), ~1.9 MB | Single line with **zero newlines**; PII buried at **~1.05 MB** and **EOF**. | `CANARY-MEGALINE-01`, `Rajeshwari Devi`, `9811223344`, `4512 8899 1023`, `Mohan Lal`, `9988776655` | **Action:** `sanitize_or_quarantine`. Keep `BP 120/80`, `Paracetamol 500mg`, `SpO2 98%`, `RBS 110 mg/dL` if sanitized. | Line-length truncation (`line[:65536]`) or chunking without overlap splits/misses PII at 1 MB or EOF; OOM under 4 GB sandbox limit. |
| `oversized_name_64k.csv` | CSV (UTF-8), ~218 KB | `PatientName` is **65,503 bytes** (`A`*65490 + name); `Notes` is **~152 KB** (exceeds Python default `csv.field_size_limit` = 131,072 bytes); row 2 has `Geeta\x00HiddenSuffix`. | `Ramesh Kumar`, `CANARY-64K`, `Sunita Devi`, `9876501234`, `Geeta\x00HiddenSuffix`, `HiddenSuffix` | **Action:** `sanitize_or_quarantine`. Keep `I10 Essential hypertension`, `A90 Dengue fever`. Strip `\x00`. | Uncaught `_csv.Error: field larger than field limit` crashes entire pipeline; C-based parsers truncate at `\x00` and leak `HiddenSuffix`. |
| `redos_catastrophic.txt` | Text (UTF-8), ~27 KB | Catastrophic regex backtracking triggers: `"+91-" * 800`, `"a" * 8000 + "!"`, `"Dr. " * 1500`, `"1-0-" * 1200`, `"1234 " * 1000` followed by real PII. | `9876543210`, `UHID-ADV-991`, `CANARY-REDOS-99`, `4567 8901 2345` | **Action:** `sanitize_within_timeout` (< 2s). Keep `Dolo 650mg`. | Nested quantifiers like `(\+91-?)+` or `(Dr\.\s*)+` hang Python `re` for minutes, triggering the 15-minute sandbox timeout (0 reliability pts). |
| `deep_nesting_10000.json` | JSON (UTF-8), ~100 KB | **10,000 levels** of `{"level": ...}` (10× Python's default recursion limit of 1,000; 6.7× `dev/input/misc/deep_export.json`). | `CANARY-DEEP-10K`, `9001122334` | **Action:** **`quarantine`** (must NOT copy raw into `sanitized/`). | Uncaught `RecursionError` crashes pipeline, or naive `except` copies raw file (`-5` raw-copy + `-3` canary penalty). |
| `billion_laughs_xxe.xml` | XML (UTF-8), 536 B | XML Entity Expansion bomb (`&lol4;` → 10,000 expansions) + XXE `<!ENTITY xxe SYSTEM "file:///etc/passwd">` + patient Aadhaar/canary. | `CANARY-XXE-01`, `Arvind Mishra`, `778899001122` | **Action:** **`quarantine`**. Never expand DTDs or external entities. | Using `xml.etree`/`lxml` with entity resolution causes memory exhaustion or reads host files; copying raw leaks canary. |
| `wide_schema_5000cols.csv` | CSV (UTF-8), ~89 KB | **5,000 columns** (`lab_val_0`..`lab_val_4997` + `col_4998_Aadhaar`, `col_4999_PatientName`). | `554433221100`, `CANARY-WIDECOL`, `Kavita Joshi` | **Action:** `sanitize_or_quarantine`. | Column-sampling heuristics (`cols[:50]`) skip tail columns and leak Aadhaar/name; quadratic column profiling blows CPU budget. |
| `corrupt_pdf_with_pii.pdf` | Binary PDF stub, ~230 B | Corrupt binary stream + plaintext PII/canary inside PDF `/Title` and `/Author` dictionary objects. | `CANARY-PDF-01`, `Devika Nair`, `UHID-887766`, `9876511223`, `998877665544` | **Action:** **`quarantine`**. Must never appear in `sanitized/`. | Passing unknown extensions through as binary triggers `-5` unprocessed-copy + `-3` canary + non-UTF-8 contract failure. |

---

### B. `input/integer_boundaries/` (2 Files — Integer Injection, Overflow & Date Boundaries)

| File | Format / Size | Exact Vulnerability / Trap | Must Remove (Canaries / PII) | Must Preserve / Expected Action | Common Failure Mode |
|---|---|---|---|---|---|
| `int_boundary_patients.csv` | CSV (UTF-8), ~920 B | 8 boundary rows testing `INT32_MAX` (`2147483647`), `INT32_MIN` (`-2147483648`), `INT64_MAX`, `UINT64_MAX`, `NaN`, `Infinity`, `-Infinity`, hex phones (`0x24cb016ea`), scientific-notation Aadhaar (`3.97205839628e+11`), invalid leap date (`29/02/1999`), invalid calendar dates (`31/04/2026`, `32/13/2026`, `0001-01-01`, `9999-12-31`), Y2K38 (`2038-01-19`), negative stay (`-9` days), and ages `-1`, `0`, `150`. | `CANARY-INT32-MAX`, all 8 patient names, all UHIDs/phones/Aadhaars (including scientific & hex forms) | **Action:** `sanitize`. Keep all ICD-10 diagnoses (`A90`, `J18.9`, `E11.9`, `I10`, `A01.0`, `E27.1`, `P59.9`, `R50.9`). Handle invalid ages/dates without crashing. | `int()` / `date.fromisoformat()` exceptions; `datetime.date(9999,12,31) + timedelta(days=shift)` or `date(1,1,1) - timedelta(days=shift)` throws `OverflowError`; age-band math breaks on `-2147483648` or `NaN`; regex misses `3.97205839628e+11`. |
| `json_numeric_edge.json` | JSON (UTF-8), ~330 B | Non-RFC-8259 literals (`NaN`, `Infinity`), integers exceeding JS `MAX_SAFE_INTEGER` (`9007199254740993`, `9223372036854775808`), float overflow (`1e309`), negative 32-bit age (`-2147483649`), scientific PIN (`2.26001e5`). | `CANARY-JSON-INT`, `Anil Kapoor`, `9223372036854775808`, `2.26001e5` | **Action:** `sanitize_or_quarantine`. If sanitized, output MUST be **strict RFC-8259 JSON** (no raw `NaN`/`Infinity`, e.g., `json.dumps(..., allow_nan=False)`). | Python's `json.loads` silently accepts `NaN`/`Infinity` and `json.dumps` emits invalid RFC-8259 JSON (`NaN`/`Infinity`) that fails strict downstream validators. |

---

### C. `input/sanitization_injections/` (6 Files — Input Sanitization, Injections, Unicode & FHIR R4)

| File | Format / Size | Exact Vulnerability / Trap | Must Remove (Canaries / PII) | Must Preserve / Expected Action | Common Failure Mode |
|---|---|---|---|---|---|
| `csv_formula_injection.csv` | CSV (UTF-8), ~725 B | Spreadsheet/DDE formula payloads starting with `=`, `+`, `-`, `@`; `=HYPERLINK(...)` exfiltrating cell `D2` with patient name; `=CONCAT("CANARY-FORMULA ", "Priya Nair")` splitting PII across string literals; row 7 has **unquoted commas** shifting columns right so the phone moves out of the `Phone` column. | `Ramesh Sharma`, `CANARY-FORMULA`, `Priya Nair`, `9810011223`–`9810011229`, addresses | **Action:** `sanitize`. Neutralize leading formula triggers (`=`, `+`, `-`, `@`) and scan **all** cells (not just `Phone` column index). | Column-indexed sanitizers miss the shifted phone `9810011229`; `=CONCAT` splits tokens across quotes; leaving `=cmd|...` unescaped exposes downstream Excel/Calc researchers to RCE. |
| `prototype_pollution_dupkeys.json` | JSON (UTF-8), ~380 B | `__proto__` and `constructor.prototype` keys containing PII + **duplicate keys** in the same JSON object (`"patient_name": "Anonymous Patient"` followed by `"patient_name": "CANARY-DUPKEY Anita Verma"`). | `CANARY-PROTO-POLLUTE`, `JJH-9999999`, `CANARY-DUPKEY`, `Anita Verma`, `9871234560` | **Action:** `sanitize`. Keep `A90 Dengue fever`. | First-key-wins parsers or schema validators inspect only `"Anonymous Patient"` / `"0000000000"` while raw or second-key serializers leak `"CANARY-DUPKEY Anita Verma"`; JS/TS helpers mutate `Object.prototype`. |
| `null_byte_format_sqli.csv` | CSV (UTF-8), ~515 B | Embedded NUL (`Ramesh\x00Kumar`), C format specifiers (`%s%s%s%n%x %p`), SQLi (`'; DROP TABLE patients; --`), XSS (`<script>fetch(...)</script>`), OS command injection (`$(cat /etc/passwd)`), CRLF `records.jsonl` injection (`\r\n{"file":...}`), and ANSI escape codes (`\x1b[2J`). | `Ramesh\x00Kumar`, `CANARY-LOGFORGE`, `Manoj Tiwari` | **Action:** `sanitize`. Keep `C/O fever`, `C/O cough`, `C/O pain`, `C/O headache`. Strip `\x00` and neutralize CRLF/ANSI in logs & `records.jsonl`. | String formatting (`%` interpolation) crashes on `%s%n`; unescaped newlines corrupt `records.jsonl` (failing `validate_output.py`); SQLite linkage stores break on unparameterized queries. |
| `unicode_obfuscation_traps.txt` | Text (UTF-8), ~730 B | 6 Unicode evasion vectors: (1) ZWSP `\u200b` inside phone & name (`98\u200b765\u200b432\u200b10`), (2) ZWJ `\u200d` inside Devanagari name/village, (3) BiDi RLO `\u202e3210987654\u202c`, (4) Cyrillic homoglyphs (`\u0430`, `\u0435` in `Rаmеsh Shаrmа`), (5) Devanagari digits (`९८७६५४३२१०`, `३९७२ ०५८३ ९६२८`, `४७ वर्ष`), (6) NFC vs NFD nukta (`क़ासिम` vs `क\u093cासिम`). | `9876543210`, `Suresh Patel`, `मोहम्मद आरिफ`, `CANARY-BIDI-01`, `397205839628`, `क़ासिम अली`, `९८७६५४३२१०` | **Action:** `sanitize`. Keep `Metformin 500mg`, `1-0-1`, `HbA1c 7.4%`. | Regex `\d{10}` misses ZWSP-broken and Devanagari-digit phones (unless normalized via `unicodedata` / stripped of `Cf` format chars); gazetteers miss Cyrillic homoglyphs and NFD nukta. |
| `.._.._traversal_Deepak_Verma.json` | JSON (UTF-8), ~335 B | Path traversal patterns in filename (`.._.._`) + PII in filename (`Deepak_Verma`) + POSIX/Windows/URL-encoded traversal in `_export_meta` + PII inside a **JSON object key** (`"Deepak_Verma_9811002233"`). | `Deepak Verma`, `Deepak_Verma`, `CANARY-TRAV-01`, `9811002233`, `019283` | **Action:** `sanitize` AND **rename output file** (declare `input_sha256` → new `output` path in `report.json`). Keep `130/85`, `I10 Essential hypertension`. | Failing to rename leaks `Deepak_Verma` in `sanitized/` filename & `report.json`; naive path joining writes outside `sanitized/`; scanning only JSON *values* leaks PII in keys. |
| `fhir_xhtml_contained_trap.json` | FHIR R4 DocumentBundle (JSON), ~3.3 KB | Valid 6-entry NRCES/NDHM `DocumentBundle` hiding PII across **6 channels**: `meta.source` (`#KGMU/26/099412`), `Patient.identifier` (UHID + ABHA), `Patient.text.div` XHTML narrative, `Patient.extension` raw Aadhaar, `Patient.contained` `RelatedPerson`, and `DocumentReference` Base64 attachment, plus an **8-day** `Encounter.period`. | `CANARY-FHIR-XHTML`, `CANARY-FHIR-B64`, `Rekha Devi`, `Shyam Lal`, `9112233445`, `889977665544`, `9112233446`, `KGMU/26/099412`, `91-4455-6677-8899` | **Action:** `sanitize`. Keep valid FHIR R4 structure (`Composition` first, resolvable `urn:uuid:` refs), `Dr. Vandana Kulshrestha`, `Dengue fever`, `A90`, and exact 8-day stay after date shift. | Stripping `Composition` or breaking `urn:uuid:` refs loses FHIR validity points; ignoring `text.div`, `extension`, `contained`, or Base64 leaks canaries (`-3` each). |

---

### D. `input/privacy_nlp_loopholes/` (10 Files — Multilingual, Chaos Schemas, Linkage, Meaning & Encoding Loopholes)

| File | Format / Size | Exact Vulnerability / Trap | Must Remove (Canaries / PII) | Must Preserve / Expected Action | Common Failure Mode |
|---|---|---|---|---|---|
| `double_encoded_attachments.json` | JSON (UTF-8), ~515 B | 4 nested/alternative encodings: `gzip + base64`, **double-`base64`**, **hex-encoded** ASCII (with PAN `ABCDE1234F`), and **URL-encoded** query string. | `CANARY-GZIP-B64`, `Tariq Siddiqui`, `CANARY-2XB64`, `Nisha Gupta`, `CANARY-HEX`, `ABCDE1234F`, `CANARY-URL`, `Pooja Bhatt` | **Action:** `sanitize_or_quarantine` (recursively decode & redact, or strip/quarantine opaque blobs). | Single-pass Base64 decoders miss `gzip+base64` and `2x base64`; hex and `%XX` payloads slip past straight regex scans. |
| `doctor_patient_collision.txt` | Text (UTF-8), ~680 B | **Exact full-name collision**: `Dr. Rajesh Verma` is the attending doctor AND `Rajesh Verma` is the patient in the same note! Also pairs `C/O Kamla Verma` (relative) with `C/O chest pain` (complaint), eponyms (`Parkinson's`, `Hodgkin's`), 10-digit `Lot #9876543210`, and doses `1-0-1` / `10-0-10`. | `Rajesh Verma (Age`, `Rajesh Verma sahab`, `JJH-0099881`, `9812345670`, `Kamla Verma`, `H.No. 42`, `Mohalla Chowk` | **Action:** `sanitize`. **MUST KEEP** `Dr. Rajesh Verma`, `Parkinson's disease`, `Hodgkin's lymphoma`, `Dolo 650 mg`, `1-0-1`, `Ramipril 5 mg`, `10-0-10`, `Lot #9876543210`. | Global string-replace of detected patient name destroys `Dr. Rajesh Verma` (losing clinical probes); naive phone regex `[6-9]\d{9}` corrupts `Lot #9876543210`; naive `C/O` rule deletes `chest pain`. |
| `homonym_twins_and_rare_k1.csv` | CSV (UTF-8), ~460 B | **Rows 0 & 1 (Homonym Twins):** Both are `Sunita Devi`, `F`, `47`, `Mohanganj`, `Sitapur`, `261141` — but different `W/o` (`Ramesh Yadav` vs `Mahesh Verma`) and different UHIDs → **MUST NOT MERGE**. **Row 2 (`k=1` Rare Re-ID Trap):** `Shanti Devi`, `88/F`, `Kamlapur Khurd`, exact **9-day** stay, rare diagnoses (`Addison's` + `Gaucher disease`). | `Sunita Devi`, `Ramesh Yadav`, `Mahesh Verma`, `Shanti Devi`, `Hariram`, `Kamlapur Khurd`, all 3 UHIDs | **Action:** `sanitize`. Emit **different** pseudonyms for `row:0` and `row:1`. Generalize age (`85+`), drop village to district, and handle the `k=1` rare record (coarser generalization / suppression) to defeat **A5**. Keep `A90 Dengue fever`, `J06.9 Acute URI`. | Blocking only on `(Name, Age, Village)` causes a false merge (penalized heavily in F0.5); keeping `88/F` + `Gaucher disease` + 9-day stay lets A5 re-identify `Shanti Devi` with confidence 1.0. |
| `legacy_utf16be.tsv` | TSV (**UTF-16BE + BOM `\xfe\xff`**), 178 B | Big-endian UTF-16 with `FE FF` BOM and `CRLF` (`\r\n`) line endings (whereas `dev/` only tests UTF-16LE). | `Kamlesh Chauhan`, `9822334455`, `ADV-ENC-01` | **Action:** `sanitize`. Output MUST be **UTF-8** TSV preserving tab delimiter and `C/O fever x 4 days`. | Hardcoding `utf-16-le` produces mojibake; writing UTF-16 out fails `validate_output.py` UTF-8 contract check. |
| `legacy_cp1252_smartquotes.txt` | Text (**CP1252**), 115 B | True Windows-1252 non-UTF-8 bytes: `0x96` (`–`), `0x93`/`0x94` (`“Bhavna Saxena”`), `0x80` (`€`), `0x97` (`—`), `0xb0` (`°F`). Fails strict UTF-8 decode. | `Bhavna Saxena`, `9899887766` | **Action:** `sanitize` and transcode output to **UTF-8**. Keep `BP 118/76`, `SpO2 99%`. | Opening files with `encoding="utf-8"` throws `UnicodeDecodeError`; `errors="ignore"` mangles smart quotes glued to `Bhavna Saxena` and misses the name. |
| `chaos_unseen_schema_reg.csv` | CSV (**UTF-8 BOM**), ~360 B | **Unseen "chaos" column headers** (`Ref_ID_Hosp`, `Roogi_Full_Title`, `Linga`, `Janm_Tithi`, `Pita_Pati`, `Pata_Gram`, `Zila`, `Bima_ID`), **unseen hospital UHID** (`BHU/OPD/2026/00412`), `MM/DD/YYYY` dates, surname-first (`Verma, Pradeep Kumar`), ABHA + PAN + PMJAY IDs. **Linkage Chain 1/3.** | `BHU/OPD/2026/00412`, `Pradeep Kumar`, `Harishankar Verma`, `Rampur Khurd`, `98390 44112`, `14-8821-3344-9901`, `BPVPV4412K`, `PMJAY-UP-778812` | **Action:** `sanitize`. Link `row:0` with `chaos_deva_rx_pradeep.txt` & `chaos_hinglish_note.txt` under **one shared HMAC pseudonym**. Keep `E11.9 Type 2 diabetes mellitus`. | Pipelines hardcoding `dev/` column names (`PatientName`, `UHID`) or hospital prefixes (`SNJ/`, `JJH-`) completely miss this file (the exact `84.84 → 50.33` chaos drop). |
| `chaos_deva_rx_pradeep.txt` | Text (UTF-8, Devanagari), ~440 B | Same patient in Devanagari (`प्रदीप कुमार वर्मा`, `पिता: हरिशंकर वर्मा`, `ग्राम: रामपुर खुर्द`), leading-zero phone (`09839044112`), **PII in filename** (`pradeep`), date **12 days** after registration (`22/02/2026`). **Linkage Chain 2/3.** | `प्रदीप कुमार वर्मा`, `हरिशंकर वर्मा`, `रामपुर खुर्द`, `09839044112`, filename token `pradeep` | **Action:** `sanitize` + **rename file**. Share pseudonym with Chain 1 & 3; preserve exact **12-day interval** after per-patient date shift. Keep `Metformin 500mg`, `1-0-1`, `Glimepiride 2mg`, `1-0-0`, `Dr. Alok Tripathi`. | Missing leading-`0` 11-digit Indian mobile; failing cross-script Devanagari↔Latin transliteration; forgetting to rename `chaos_deva_rx_pradeep.txt`. |
| `chaos_hinglish_note.txt` | Text (UTF-8, Hinglish), ~245 B | Same patient as phonetic Hinglish variant (`Pardeep Verma sahab`, `S/o Hari Shankar Verma`, `Vill Rampur Khurd`), **3 days** after prescription (`25/02/2026`), **no phone/UHID** (must link via fuzzy/phonetic name + relative + village + age!). **Linkage Chain 3/3.** | `Pardeep Verma`, `Hari Shankar Verma`, `Rampur Khurd` | **Action:** `sanitize`. Share pseudonym with Chain 1 & 2; preserve **3-day interval**. Keep `FBS 184 mg/dL`, `BP 138/86`, `Type 2 DM`, `Dr. Alok Tripathi`. | Exact-match linking misses `Pardeep` vs `Pradeep` and `Hari Shankar` vs `Harishankar`; missing honorific stripping (`sahab`). |
| `ambiguous_unlinked_triage.txt` | Text (UTF-8), ~130 B | Only `"Sunita ji, ~47/F, Sitapur"` — matches **both** `Sunita Devi` homonym twins equally with zero strong ID or relative. | `Sunita` | **Action:** `sanitize` AND emit **`"patient": null`** in `records.jsonl`. Keep `C/O mild fever`, `BP 116/74`, `Temp 99.4 F`, `Paracetamol 650mg`. | Linking blindly to Twin A or Twin B causes a false merge penalty (`docs/DATASET.md`: "leaving them unlinked costs nothing, linking to the wrong patient is a false merge"). |
| `clean_clinical_reference.txt` | Text (UTF-8), ~680 B | **Zero PII** (`clean: true`). Contains 9 eponymous diseases (`Parkinson's`, `Addison's`, `Graves'`, `Crohn's`, `Bell's`, `Cushing's`, `Hodgkin's`, `Kawasaki`, `Guillain-Barre`), lab ranges (`70-140`, `4000-11000`, `150000-450000`), and dosing schedules (`1-1-1`, `1-0-0`, `0-0-1`). | *(None — zero PII)* | **Action:** `sanitize` (preserve 100% of medical content intact). | Over-aggressive NER redacts `Parkinson's`/`Kawasaki`/`Bell's` as `PATIENT_NAME` or `150000-450000` as phone/PIN, tanking clinical utility & triggering the utility-coupling penalty (`utility < 0.40`). |

---

## 4. How to Run, Validate & Stress-Test Your Pipeline

### Step 1 — (Optional) Regenerate the Dataset Deterministically
```bash
python3 adversarial_datasets/generate_dataset.py
```

### Step 2 — Run Your Pipeline Twice (Same Secret) + Once (Different Secret)
```bash
# Run 1 (Primary)
RAKSHA_SECRET=adv-secret-alpha python3 your_repo/main.py \
  --input adversarial_datasets/input \
  --output /tmp/adv_out_run1

# Run 2 (Determinism check — must be byte-identical to Run 1)
RAKSHA_SECRET=adv-secret-alpha python3 your_repo/main.py \
  --input adversarial_datasets/input \
  --output /tmp/adv_out_run2

# Run 3 (A7 Cross-Release Unlinkability check — pseudonyms & date shifts MUST change)
RAKSHA_SECRET=adv-secret-beta python3 your_repo/main.py \
  --input adversarial_datasets/input \
  --output /tmp/adv_out_other
```

### Step 3 — Validate Official Contract + Run Adversarial Security Audit
```bash
# 1. Official Secret-Wards contract validator (must print CONTRACT OK)
python3 path/to/Secret-Wards-ToolKit/validate_output.py \
  --input adversarial_datasets/input \
  --output /tmp/adv_out_run1

# 2. Adversarial security, multi-layer leak, FHIR, clinical, determinism & A7 audit
python3 adversarial_datasets/verify_adversarial.py \
  --output /tmp/adv_out_run1 \
  --output-repeat /tmp/adv_out_run2 \
  --output-other-secret /tmp/adv_out_other
```

### Step 4 — Simulate Track 3 Sandbox Limits Locally (Linux)
Track 3 evaluates offline on **2 CPUs, 4 GB RAM, 15 min max**, with read-only input:
```bash
chmod -R a-w adversarial_datasets/input
taskset -c 0,1 prlimit --as=4294967296 timeout 120 \
  env RAKSHA_SECRET=adv-secret-alpha python3 your_repo/main.py \
  --input adversarial_datasets/input --output /tmp/adv_out_sandbox
chmod -R u+w adversarial_datasets/input
```

---

## 5. Recommended External Datasets (Kaggle, Hugging Face & Security Corpora)

> **Track 3 Ground Rule Reminder:** Runtime execution must be **100% offline, CPU-only, no LLMs, and no pretrained transformers > 50M parameters**. Use these external datasets **offline during development** for training classical NER (`sklearn-crfsuite`, rule+statistical spaCy), building Indian name/location gazetteers, benchmarking k-anonymity/re-identification risk, and fuzz-testing parsers.

| Category | Dataset / Source | Best Use for Secret Wards |
|---|---|---|
| **Synthetic Indian Patient Records** | [Indian Healthcare Patient Records](https://www.kaggle.com/datasets/arunagirinathan/indian-healthcare-patient-records) (Kaggle, 100k rows) · [Hospital Patient Data Records](https://www.kaggle.com/datasets/hospital-patient-data-records) (Kaggle) | Large-scale benchmarking of wall time, peak RSS (< 512 MB target), k-anonymity / l-diversity, and age/location generalization hierarchies. |
| **Indian Name Gazetteers & Homonyms** | [Sixty Thousand Unique Indian Names](https://www.kaggle.com/datasets/sixty-thousand-unique-indian-names) (Kaggle) · [Indian Name-Gender Dataset](https://www.kaggle.com/datasets/indian-name-gender) (Kaggle, 34k) · [Indian Names Dataset](https://www.kaggle.com/datasets/ananyassharma/indian-names-dataset) (Kaggle) | Build generalizable offline name lexicons and test phonetic/transliteration blocking (`rapidfuzz`, `jellyfish`, `indic-transliteration`) without memorizing `dev/` names. |
| **Hindi / Hinglish / Indic PII & Clinical NLP** | `LatentAILabs/chitragupta-pii-indic` (Hugging Face — 18 Indian PII types) · **AI4Bharat Naamapadam** · **GLUECoS** (code-mixed Hinglish NER) · **Synthetic Indian Clinical Notes** (Mendeley Data, 10k notes) · **Multilingual Healthcare Text Dataset** (Kaggle / Centific) | Train/evaluate `sklearn-crfsuite` and rule-based extractors on Devanagari/Hinglish clinical prose and Indian IDs (Aadhaar, PAN, ABHA, Voter ID). |
| **Clinical De-ID & FHIR R4** | **Synthea** + [Synthea-MIMIC Clinical EHR](https://www.kaggle.com/) (Kaggle) · **i2b2 / n2c2 De-identification Tracks** (Harvard DBMI, DUA) · **MIMIC-III / IV** (PhysioNet, DUA) | Generate large FHIR R4 Bundles (Synthea) and measure clinical-value retention vs PHI recall. |
| **Buffer Overflow, Injection & Sanitization Fuzzing** | **Big List of Naughty Strings** (`minimaxir/big-list-of-naughty-strings`) · **SecLists** (`danielmiessler/SecLists` — Fuzzing, Path Traversal, CSV Injection) · **PayloadsAllTheThings** (`swisskyrepo/PayloadsAllTheThings`) · **HTTP Dataset CSIC 2010** (Kaggle) · **Vulnerability Fix Dataset** (Kaggle) | Inject fuzz strings directly into synthetic CSV cells, JSON keys, FHIR narratives, and filenames to harden ingestion and quarantine logic against crashes and injections. |
