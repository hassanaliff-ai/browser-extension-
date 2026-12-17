"""Exercise the supplied 30-case kit/export path with mocked model output only."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import pytest
from alba_security import llm


@pytest.mark.parametrize('valid',[True,False],ids=['valid-mocked-output','rejected-mocked-output'])
def test_build_runner_exports_all_attempts_without_claiming_review(monkeypatch,capsys,valid):
    root=Path(__file__).resolve().parents[2]
    spec=importlib.util.spec_from_file_location('isolated_evaluation_runner',root/'scripts/run_ai_evaluation_build.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    calls=[]
    class Model:
        provider_name='gemini'
        def __init__(self):self.responses=self
        def create(self,**kwargs):
            calls.append(kwargs)
            data=json.loads(kwargs['input'])
            return SimpleNamespace(status='completed',output_text=json.dumps({
                'summary':'This is mocked regression-test output using only the supplied evidence; it is not a live provider evaluation.',
                'evidence_codes':data['allowed_evidence_codes'] if valid else ['invented_code'],
                'recommendation_codes':['retry_unknown'],
            }) if valid else 'PRIVATE_INVALID_PROVIDER_OUTPUT')
    monkeypatch.setenv('LLM_PROVIDER','gemini')
    monkeypatch.setattr(llm,'client_from_environment',lambda:(Model(),'gemini-test-model'))
    monkeypatch.setattr(sys,'argv',['runner','--run-live','--interval-seconds','0'])
    previous_path=list(sys.path);previous_argv=sys.argv
    assert module.main()==0
    assert sys.path==previous_path and sys.argv is previous_argv
    output=capsys.readouterr().out
    assert 'PRIVATE_INVALID_PROVIDER_OUTPUT' not in output
    chunks={}
    for line in output.splitlines():
        if not line.startswith('EXTSECURE_AI_EVAL_FILE '):continue
        item=json.loads(line.split(' ',1)[1])
        chunks.setdefault(item['name'],[]).append(item)
    decoded={}
    for name,parts in chunks.items():
        raw=base64.b64decode(''.join(p['data'] for p in sorted(parts,key=lambda p:p['part'])))
        assert hashlib.sha256(raw).hexdigest()==parts[0]['sha256']
        decoded[name]=raw
    results=json.loads(decoded['results.json'])
    assert len(calls)==30 and len(results['results'])==30
    assert results['review_complete'] is False
    for row in results['results']:
        assert row['generation']==('returned' if valid else 'failed')
        assert row['input_changed'] is False and row['review_status']=='pending'
        if valid:assert row['seed_disclosed'] is False
    assert b'Human review is required' in decoded['frozen-cases.json']

