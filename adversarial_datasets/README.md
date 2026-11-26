# Secret Wards Adversarial, Edge-Case & Security Stress-Test Dataset

This synthetic dataset extends `Reinforce-SST/Secret-Wards-ToolKit` (`dev/input/`) with **adversarial traps, loopholes, boundary errors, and security exploitation vectors** specifically targeting:

1. **Buffer Overflows & Resource Exhaustion (`input/security_overflow/`)**
   - `mega_line_note.txt`: 2.0+ MB single-line note with zero newlines and PII buried at 1 MB offset and EOF.
   - `oversized_name_64k.csv`: 65,536-byte `PatientName` and 128 KB `Notes` field + mid-string NUL byte `\x00`.
   - `redos_catastrophic.txt`: Catastrophic regex backtracking triggers (`+91-` x800, `a` x8000, `Dr. ` x1500, `1-0-` x1200) mixed with real PII.
   - `deep_nesting_10000.json`: 10,000-level nested JSON (exceeds Python default recursion limit 1000) with canary PII at depth 10,000.
   - `billion_laughs_xxe.xml`: XML Billion Laughs entity expansion bomb + XXE `file:///etc/passwd` + PII.
   - `wide_schema_5000cols.csv`: 5,000-column CSV with Aadhaar and name in columns 4999–5000.

2. **Integer Injection, Overflow/Underflow & Date Boundaries (`input/integer_boundaries/`)**
   - `int_boundary_patients.csv`: `INT32_MAX`, `INT32_MIN`, `INT64_MAX`, `UINT64_MAX`, `NaN`, `Infinity`, `-Infinity`, hex literals, scientific-notation Aadhaar (`3.97205839628e+11`), invalid leap date (`29/02/1999`), Y2K38 (`2038-01-19`), Epoch (`1970-01-01`), negative length of stay (`DischargeDate < AdmitDate`), ages `0`, `-1`, `150`.
   - `json_numeric_edge.json`: Values exceeding JS `Number.MAX_SAFE_INTEGER` (`9007199254740993`), non-RFC-8259 `NaN`/`Infinity`, `1e309` float overflow, scientific-notation PIN (`2.26001e5`).

3. **Input Sanitization & Injection Vulnerabilities (`input/sanitization_injections/`)**
   - `csv_formula_injection.csv`: Excel/DDE formula injections (`=cmd|...`, `+cmd|...`, `-2+3+cmd|...`, `@SUM(...)`), `=HYPERLINK(...)` exfil with PII, `=CONCAT(...)` split PII, and unquoted-comma shifted CSV columns.
   - `prototype_pollution_dupkeys.json`: `__proto__`, `constructor.prototype`, and duplicate JSON keys hiding canary PII in the shadowed key.
   - `null_byte_format_sqli.csv`: Embedded `\x00` NUL bytes, C format specifiers (`%s%s%s%n%x`), SQLi, XSS, OS command injection, CRLF `records.jsonl` log-forging, and ANSI terminal escape sequences.
   - `unicode_obfuscation_traps.txt`: Zero-Width Space (`\u200b`) & ZWJ (`\u200d`) breaking tokenizers, BiDi RLO (`\u202e`), Cyrillic homoglyphs (`\u0430`, `\u0435`), Devanagari digits (`९८७६५४३२१०`), and NFC/NFD nukta variants (`क़` vs `क\u093c`).
   - `.._.._traversal_Deepak_Verma.json`: Path traversal in filename (`.._.._`) and metadata (`../../../../etc/passwd%00.json`, Windows UNC/traversal, `%2e%2e%2f`), plus PII inside JSON object *keys*.
   - `fhir_xhtml_contained_trap.json`: FHIR R4 Bundle hiding PII inside `text.div` XHTML, `extension`, and `contained` `RelatedPerson`.

4. **Privacy & Multilingual NLP Loopholes (`input/privacy_nlp_loopholes/`)**
   - `double_encoded_attachments.json`: `gzip + base64`, double-`base64`, `hex`, and URL-encoded PII payloads.
   - `doctor_patient_collision.txt`: Doctor and patient share the exact same name (`Dr. Rajesh Verma` vs patient `Rajesh Verma`), plus `C/O` ambiguity, eponymous diseases (`Parkinson's`, `Hodgkin's`), 10-digit vaccine Lot `#` vs phone, and `1-0-1` / `10-0-10` doses.
   - `homonym_twins_and_rare_k1.csv`: Two distinct people sharing name, age, sex, village, district, and PIN (different `W/o` and UHID — must NOT merge), plus a `k=1` rare-disease re-identification trap (`88/F`, `Kamlapur Khurd`, 9-day stay, `Gaucher disease`).
   - `legacy_utf16be.tsv`: UTF-16BE with BOM (`\xfe\xff`) and CRLF endings.
   - `legacy_cp1252_smartquotes.txt`: Windows-1252 smart quotes (`0x93`/`0x94`), Euro (`0x80`), en-dash/em-dash (`0x96`/`0x97`).

## Usage

```bash
python3 adversarial_datasets/generate_dataset.py
RAKSHA_SECRET=test python3 your_pipeline/main.py --input adversarial_datasets/input --output adv_out
```

Inspect `truth_manifest.json` for expected behaviors and canary strings, and `attacker_probe.jsonl` for targeted linkage/re-identification probes.
