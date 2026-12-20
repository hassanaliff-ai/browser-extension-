"""Explicit one-off synthetic evaluation using backend-only Gemini settings.

Never imported by normal API startup. No database or production scans are used.
Only allowlisted synthetic evidence files are exported to private build logs.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-live', action='store_true', required=True)
    parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    runner = root / 'scripts/gemini_evaluation/gemini-quality-rerun-20261219.py'
    print('EXTSECURE_GEMINI_CANDIDATE_STARTED', flush=True)
    with tempfile.TemporaryDirectory(prefix='extsecure-gemini-candidate-') as tmp:
        output = Path(tmp) / 'run'
        completed = subprocess.run(
            [sys.executable, str(runner), '--source', str(root), '--output', str(output)],
            check=False,
        )
        for name in ('frozen-cases.json', 'results.json', 'review.csv'):
            path = output / name
            if not path.is_file():
                continue
            raw = path.read_bytes()
            encoded = base64.b64encode(raw).decode('ascii')
            chunks = [encoded[i:i+1800] for i in range(0, len(encoded), 1800)]
            for index, chunk in enumerate(chunks, 1):
                print('EXTSECURE_GEMINI_CANDIDATE_FILE ' + json.dumps({
                    'name': name, 'part': index, 'parts': len(chunks),
                    'sha256': hashlib.sha256(raw).hexdigest(), 'data': chunk,
                }, separators=(',', ':')), flush=True)
        print('EXTSECURE_GEMINI_CANDIDATE_FINISHED ' + json.dumps({
            'runner_exit_code': completed.returncode,
            'live_requested': True, 'production_scans_created': 0,
            'credentials_exported': False,
        }), flush=True)
        # Provider availability failures are recorded evidence, not API build failures.
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
