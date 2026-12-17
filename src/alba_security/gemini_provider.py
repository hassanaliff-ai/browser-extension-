"""Stateless, server-only Gemini adapter for the existing narrative boundary."""
import json
import re
from types import SimpleNamespace
import httpx
from openai import APIConnectionError, APIStatusError, APITimeoutError

ORIGIN = 'https://generativelanguage.googleapis.com'


class GeminiModelClient:
    provider_name = 'gemini'

    def __init__(self, api_key):
        self._api_key = api_key
        self.responses = self

    def create(self, *, model, instructions, input, max_output_tokens, store=False, text=None):
        if store or not re.fullmatch(r'gemini-[a-z0-9.-]+', model or ''):
            raise ValueError('Gemini requires a model ID and stateless generation')
        payload = {
            'systemInstruction': {'parts': [{'text': instructions}]},
            'contents': [{'role': 'user', 'parts': [{'text': input}]}],
            'generationConfig': {'maxOutputTokens': min(max_output_tokens, 900)},
        }
        if model.startswith('gemini-3.'):
            payload['generationConfig']['thinkingConfig'] = {'thinkingLevel': 'MINIMAL'}
        if text is not None:
            payload['generationConfig'].update(responseMimeType='application/json',
                responseJsonSchema=text['format']['schema'])
        url = ORIGIN + '/v1beta/models/' + model + ':generateContent'
        # Keys only travel in the provider header, never a URL or model prompt.
        safe_request = httpx.Request('POST', url)
        try:
            with httpx.Client(timeout=httpx.Timeout(25, connect=5), trust_env=False, follow_redirects=False) as client:
                with client.stream('POST', url, json=payload, headers={'x-goog-api-key': self._api_key}) as response:
                    if response.status_code >= 300:
                        # Never read or retain potentially sensitive provider error bodies.
                        raise APIStatusError('Gemini request failed', response=httpx.Response(
                            response.status_code, request=safe_request), body={})
                    parts, size = [], 0
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > 65536:
                            raise ValueError('Gemini response exceeded its limit')
                        parts.append(chunk)
                    result = json.loads(b''.join(parts))
        except httpx.TimeoutException:
            raise APITimeoutError(request=safe_request) from None
        except httpx.HTTPError:
            raise APIConnectionError(message='Gemini connection failed', request=safe_request) from None
        candidates = result.get('candidates', [])
        candidate = candidates[0] if len(candidates) == 1 else {}
        content = candidate.get('content', {}).get('parts', [])
        if any('functionCall' in part or 'functionResponse' in part for part in content):
            raise ValueError('Gemini tools are prohibited')
        output = ''.join(part['text'] for part in content
                         if isinstance(part.get('text'), str) and not part.get('thought'))
        complete = candidate.get('finishReason') == 'STOP' and bool(output)
        return SimpleNamespace(status='completed' if complete else 'incomplete', output_text=output)
