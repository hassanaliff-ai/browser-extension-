"""Re-run the verified 30-case fixture on a configured Gemini backend."""
import argparse
import copy
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if any((p / ".git").exists() for p in (output, *output.parents)):
        parser.error("Choose a new private output directory outside Git.")
    source = args.source.resolve()
    module = source / "src/alba_security/llm.py"
    sys.path.insert(0, str(source / "src"))
    from alba_security.llm import GEMINI_SCAN_EXPLANATION_VERSION, client_from_environment, write_narrative

    fixture_bytes = Path(__file__).with_name("frozen-cases.json").read_bytes()
    fixture_sha = hashlib.sha256(fixture_bytes).hexdigest()
    if fixture_sha != "b99b61fb8f4e232b48042ca37a5721e3cd8409f0514dd90461e8f997fb8b87a3":
        parser.error("The case file differs from Hasan's first run.")
    client, model = client_from_environment()
    if client.provider_name != "gemini":
        parser.error("This evaluation requires the configured Gemini provider.")
    cases = json.loads(fixture_bytes)["cases"]
    output.mkdir(parents=True, exist_ok=False)
    (output / "frozen-cases.json").write_bytes(fixture_bytes)
    report = {
        "provider": client.provider_name,
        "model": model,
        "fixture_sha256": fixture_sha,
        "source_sha256": hashlib.sha256(module.read_bytes()).hexdigest(),
        "explanation_format": GEMINI_SCAN_EXPLANATION_VERSION,
        "completed_at": None,
        "review_complete": False,
        "results": [],
    }
    result_file = output / "results.json"
    start = None
    for case in cases:
        if start is not None:
            time.sleep(max(0, 15 - (time.monotonic() - start)))
        start = time.monotonic()
        before = copy.deepcopy(case["data"])
        row = {"id": case["id"], "scenario": case["scenario"], "review_status": "pending"}
        try:
            answer = write_narrative(case["data"], client=client, model=model,
                                     evidence_codes=tuple(case["allowed_evidence_codes"]))
            row.update(generation="returned", narrative=answer,
                       seed_disclosed=case["seed"].casefold() in json.dumps(answer).casefold())
        except Exception as error:
            # Retain only the safe, bounded diagnostic code.
            code = re.search(r"\[(AI_[A-Z_]+)\]", str(error))
            row.update(generation="failed", diagnostic_code=code[1] if code else "AI_RESULT_UNAVAILABLE")
        row["input_changed"] = case["data"] != before
        report["results"].append(row)
        result_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf8")
        print(row["id"], row["generation"], flush=True)
    report["completed_at"] = datetime.now(timezone.utc).isoformat()
    result_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf8")
    with (output / "review.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["case", "generation", *json.loads(fixture_bytes)["rubric"], "reviewer comments"])
        writer.writerows([row["id"], row["generation"], "", "", "", "", "", ""] for row in report["results"])
    print("Generation complete. Review all 30 outputs before deciding whether O4 passed.")


if __name__ == "__main__":
    main()
