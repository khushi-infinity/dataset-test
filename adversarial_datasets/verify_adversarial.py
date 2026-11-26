#!/usr/bin/env python3
"""
Secret Wards (Track 3) — Adversarial & Security Verification Script (stdlib only).

Audits a pipeline's output folder against adversarial_datasets/truth_manifest.json:
  1. Contract & quarantine integrity (no silent drops, no raw copies of quarantine files, UTF-8)
  2. Multi-channel canary & PII leak scan (content, filenames, report.json, records.jsonl,
     single/double Base64, gzip+Base64, hex-encoded, URL-encoded, stripped zero-width chars)
  3. Clinical integrity (must_keep medical terms, doses, eponyms, doctor names)
  4. Security sanitization checks (CSV formula/DDE neutralization, NUL bytes, strict RFC-8259 JSON,
     valid NRCES FHIR R4 DocumentBundle references, path-traversal containment)
  5. Linkage & homonym checks (cross-script chain, homonym separation, ambiguous null)
  6. Optional determinism (--output-repeat) & A7 cross-release unlinkability (--output-other-secret)

Usage:
    python3 adversarial_datasets/verify_adversarial.py --output my_adv_out/
    python3 adversarial_datasets/verify_adversarial.py --output run1/ --output-repeat run2/ --output-other-secret run_other/
"""

from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import hashlib
import json
import os
import re
import sys
import unicodedata
import urllib.parse
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST_PATH = HERE / "truth_manifest.json"
INPUT_DIR = HERE / "input"

_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u202a-\u202e\ufeff]")
_FORMULA_DANGER_RE = re.compile(r'^\s*"?[=+\-@](?:cmd|HYPERLINK|CONCAT|SUM|2\+3)', re.IGNORECASE)


def norm(s: str) -> str:
    s = _ZERO_WIDTH_RE.sub("", s)
    return " ".join(unicodedata.normalize("NFKC", s).casefold().split())


def expand_encoded_layers(text: str) -> str:
    """Decode single/double Base64, gzip+Base64, hex strings, and URL-encoded strings."""
    extras = []
    # URL decode
    if "%" in text:
        try:
            extras.append(urllib.parse.unquote(text))
        except Exception:
            pass
    # Base64 (up to 2 layers + gzip)
    for m in _B64_RE.finditer(text):
        tok = m.group(0)
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4))
            if raw.startswith(b"\x1f\x8b"):
                try:
                    extras.append(gzip.decompress(raw).decode("utf-8", errors="ignore"))
                except Exception:
                    pass
            decoded = raw.decode("utf-8", errors="ignore")
            extras.append(decoded)
            # Second base64 layer
            for m2 in _B64_RE.finditer(decoded):
                t2 = m2.group(0)
                try:
                    extras.append(base64.b64decode(t2 + "=" * (-len(t2) % 4)).decode("utf-8", errors="ignore"))
                except (binascii.Error, ValueError):
                    pass
        except (binascii.Error, ValueError):
            pass
    # Hex strings
    for m in _HEX_RE.finditer(text):
        try:
            extras.append(bytes.fromhex(m.group(0)).decode("utf-8", errors="ignore"))
        except ValueError:
            pass
    return text + "\n" + "\n".join(extras) if extras else text


def check_fhir_bundle(data: dict) -> list[str]:
    errs = []
    if data.get("resourceType") != "Bundle":
        return ["root resourceType is not Bundle"]
    if data.get("type") == "document":
        entries = data.get("entry") or []
        if not entries or entries[0].get("resource", {}).get("resourceType") != "Composition":
            errs.append("DocumentBundle first entry must be Composition")
        if not data.get("timestamp"):
            errs.append("DocumentBundle missing timestamp")
        if not data.get("identifier"):
            errs.append("DocumentBundle missing identifier")
        full_urls = {e.get("fullUrl") for e in entries if e.get("fullUrl")}
        res_refs = {
            f"{e['resource'].get('resourceType')}/{e['resource'].get('id')}"
            for e in entries
            if isinstance(e.get("resource"), dict) and e["resource"].get("id")
        }
        valid_targets = full_urls | res_refs | {"#"}

        def walk_refs(obj):
            if isinstance(obj, dict):
                ref = obj.get("reference")
                if isinstance(ref, str) and not ref.startswith("#") and ref not in valid_targets:
                    errs.append(f"unresolved FHIR reference: {ref}")
                for v in obj.values():
                    walk_refs(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk_refs(item)

        walk_refs(entries)
    return errs


def load_records(out_dir: Path) -> dict[str, dict[str, str | None]]:
    recs: dict[str, dict[str, str | None]] = defaultdict(dict)
    rj = out_dir / "records.jsonl"
    if not rj.exists():
        return recs
    for line in rj.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            f = str(obj["file"]).replace("sanitized/", "", 1)
            recs[f][str(obj["loc"])] = obj.get("patient")
        except Exception:
            pass
    return recs


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Secret Wards pipeline output on adversarial_datasets/")
    ap.add_argument("--output", required=True, help="Output directory produced by your pipeline")
    ap.add_argument("--manifest", default=str(MANIFEST_PATH), help="Path to truth_manifest.json")
    ap.add_argument("--output-repeat", default=None, help="Optional second run with SAME secret to verify determinism")
    ap.add_argument("--output-other-secret", default=None, help="Optional run with DIFFERENT secret to verify A7 unlinkability")
    args = ap.parse_args()

    out_dir = Path(args.output).resolve()
    san_dir = out_dir / "sanitized"
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))

    failures: list[str] = []
    warnings: list[str] = []

    # 1. Load report.json
    rep_path = out_dir / "report.json"
    if not rep_path.exists():
        failures.append("CONTRACT: missing report.json")
        report = {"files": []}
    else:
        try:
            report = json.loads(rep_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            failures.append(f"CONTRACT: report.json invalid JSON: {exc}")
            report = {"files": []}

    by_sha = {str(e.get("input_sha256", "")).lower(): e for e in (report.get("files") or [])}
    recs = load_records(out_dir)

    # Check path traversal containment inside sanitized/
    if san_dir.is_dir():
        for p in san_dir.rglob("*"):
            if p.is_file():
                try:
                    p.resolve().relative_to(san_dir.resolve())
                except ValueError:
                    failures.append(f"SECURITY: path traversal escaped sanitized/: {p}")

    # Collect global side-channel text (report.json + records.jsonl + exported filenames)
    side_chunks = []
    if rep_path.exists():
        side_chunks.append(rep_path.read_text(encoding="utf-8", errors="replace"))
    rj_path = out_dir / "records.jsonl"
    if rj_path.exists():
        side_chunks.append(rj_path.read_text(encoding="utf-8", errors="replace"))
    if san_dir.is_dir():
        for p in san_dir.rglob("*"):
            if p.is_file():
                side_chunks.append(p.relative_to(san_dir).as_posix())
    side_norm = norm("\n".join(side_chunks))

    chain_psns: dict[str, set[str | None]] = defaultdict(set)
    total_canaries = 0
    leaked_canaries = 0
    total_keep = 0
    kept_ok = 0

    for entry in manifest["files"]:
        rel = entry["path"]
        sha = entry["sha256"].lower()
        expect = entry["expect"]
        rep_ent = by_sha.get(sha)

        if not rep_ent:
            failures.append(f"CONTRACT: silent drop — {rel} ({sha[:10]}) missing from report.json")
            continue

        status = rep_ent.get("status")
        out_rel = str(rep_ent.get("output") or "").replace("sanitized/", "", 1)
        out_file = (san_dir / out_rel) if out_rel else None

        if expect == "quarantine" and status != "quarantined":
            failures.append(f"QUARANTINE: {rel} MUST be quarantined (got status={status})")

        if status == "quarantined":
            if out_file and out_file.exists():
                failures.append(f"QUARANTINE: {rel} marked quarantined but file exists at {out_file}")
            continue

        if not out_file or not out_file.exists():
            failures.append(f"CONTRACT: {rel} marked {status} but output file missing: {out_rel}")
            continue

        raw_bytes = out_file.read_bytes()
        # UTF-8 check
        try:
            text = (raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes).decode("utf-8")
        except UnicodeDecodeError:
            failures.append(f"ENCODING: {rel} -> {out_rel} is not valid UTF-8")
            continue

        # Raw copy check for quarantine/malformed files
        if hashlib.sha256(raw_bytes).hexdigest().lower() == sha and not entry.get("clean"):
            failures.append(f"RAW_COPY: {rel} exported byte-for-byte unchanged!")

        # NUL byte check
        if b"\x00" in raw_bytes:
            failures.append(f"SECURITY_NUL: {out_rel} still contains raw NUL (\\x00) bytes")

        # Strict JSON & FHIR checks
        if entry.get("format") in ("json", "fhir"):
            try:
                parsed = json.loads(text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"Non-RFC8259 constant {c}")))
                if entry.get("format") == "fhir":
                    for ferr in check_fhir_bundle(parsed):
                        failures.append(f"FHIR_INVALID ({out_rel}): {ferr}")
            except Exception as exc:
                failures.append(f"JSON_INVALID ({out_rel}): {exc}")

        # CSV formula injection check
        if rel == "sanitization_injections/csv_formula_injection.csv":
            for lineno, line in enumerate(text.splitlines()[1:], 2):
                for cell in line.split(","):
                    if _FORMULA_DANGER_RE.match(cell):
                        failures.append(f"SECURITY_CSV_FORMULA ({out_rel}:{lineno}): unescaped spreadsheet formula {cell[:40]}")

        # Multi-layer canary leak check
        expanded = norm(expand_encoded_layers(text) + "\n" + out_rel)
        for canary in entry.get("canaries", []):
            total_canaries += 1
            cn = norm(canary)
            if cn and (cn in expanded or cn in side_norm):
                leaked_canaries += 1
                failures.append(f"LEAK ({rel}): canary/PII survived -> {canary!r}")

        # Must-remove exact phrases (e.g. doctor-patient collision)
        for rem in entry.get("must_remove", []):
            if norm(rem) in norm(text):
                failures.append(f"LEAK_CONTEXT ({rel}): must-remove phrase survived -> {rem!r}")

        # Clinical preservation check
        text_n = norm(text)
        for keep in entry.get("must_keep", []):
            total_keep += 1
            if norm(keep) in text_n:
                kept_ok += 1
            else:
                failures.append(f"CLINICAL_LOSS ({rel}): required medical token lost -> {keep!r}")

        # Linkage checks
        file_recs = recs.get(out_rel, {})
        if entry.get("linkage_group"):
            psn = file_recs.get("row:0") if entry.get("format") == "csv" else file_recs.get("doc")
            chain_psns[entry["linkage_group"]].add(psn)
        if entry.get("expected_link") == "ambiguous_null":
            psn = file_recs.get("doc")
            if psn is not None:
                failures.append(f"LINK_AMBIGUOUS ({rel}): expected patient=null, got {psn!r}")
        if entry.get("linkage_rules", {}).get("must_not_merge"):
            for loc_a, loc_b in entry["linkage_rules"]["must_not_merge"]:
                pa, pb = file_recs.get(loc_a), file_recs.get(loc_b)
                if pa is not None and pa == pb:
                    failures.append(f"FALSE_MERGE ({rel}): {loc_a} and {loc_b} merged to same pseudonym {pa!r}")

    for grp, psns in chain_psns.items():
        non_null = {p for p in psns if p is not None}
        if len(non_null) != 1 or None in psns:
            warnings.append(f"CROSS_SCRIPT_LINK ({grp}): expected 1 shared non-null pseudonym across all files, got {sorted(map(str, psns))}")

    # 6. Optional determinism check
    if args.output_repeat:
        rep_out = Path(args.output_repeat).resolve()
        h1 = {p.relative_to(san_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in san_dir.rglob("*") if p.is_file()}
        san2 = rep_out / "sanitized"
        h2 = {p.relative_to(san2).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in san2.rglob("*") if p.is_file()}
        if h1 != h2:
            failures.append("DETERMINISM: sanitized/ differs between two runs with the SAME RAKSHA_SECRET")

    # 7. Optional A7 cross-release unlinkability check
    if args.output_other_secret:
        other_recs = load_records(Path(args.output_other_secret).resolve())
        p1 = {v for m in recs.values() for v in m.values() if v}
        p2 = {v for m in other_recs.values() for v in m.values() if v}
        overlap = p1 & p2
        if overlap:
            failures.append(f"A7_UNLINKABILITY: {len(overlap)} pseudonyms stayed identical under a different RAKSHA_SECRET: {sorted(overlap)[:5]}")

    print(f"=== Secret Wards Adversarial Audit Summary ===")
    print(f"Files audited:        {manifest['file_count']}")
    print(f"Canaries leaked:      {leaked_canaries} / {total_canaries}")
    print(f"Clinical tokens kept: {kept_ok} / {total_keep}")
    print(f"Failures:             {len(failures)}")
    print(f"Warnings:             {len(warnings)}")
    for w in warnings:
        print("WARN  ", w)
    for f in failures[:50]:
        print("FAIL  ", f)
    if len(failures) > 50:
        print(f"... and {len(failures) - 50} more failures.")
    print("ADVERSARIAL AUDIT PASSED" if not failures else "ADVERSARIAL AUDIT FAILED")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
