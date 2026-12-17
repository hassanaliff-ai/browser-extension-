# Gemini explanations on Render

The backend supports LLM_PROVIDER=gemini, GEMINI_MODEL=gemini-3.1-flash-lite and GEMINI_API_KEY. Keep the API key in the Render secret environment; do not put it in the extension, GitHub, logs or a URL. Use a free-tier Google AI Studio project with billing disabled when no paid usage is authorized. Free-tier quotas and Google data-use terms apply; availability is not guaranteed 24/7.

The adapter uses only the fixed Google HTTPS generateContent origin, header authentication, bounded non-streamed text and structured JSON. It does not enable tools, grounding, URL context, provider fallback or paid OpenAI calls. Only final text is returned to the existing narrative schema/evidence validation. Provider errors use fixed sanitized classifications. Explanations remain reviewable drafts and do not calculate or modify the stored risk score.

With optional content sharing off, the existing evidence-only path sends no page URL, page text, uploaded file content or raw finding detail. Saved explanations and consent handling retain existing authentication and ownership checks. The cache separates providers and models so a previous model's response is not reused as evidence of a new provider call. Stored historical explanations remain visible.

Configure the provider only after the new source revision is deployed. A new deployment is required for saved environment values. Automatic statistical reports remain statistical; manual AI reports use the selected provider and retain Gemini provenance.

The 30-case synthetic kit is a separate direct-model evaluation. Do not create production scans for its synthetic cases. A real signed-in example.com scan/explanation with content sharing off must separately verify explanation persistence and unchanged score/severity. Local mocked regression tests are not live provider-quality results.

## One-off 30-case evaluation after approval

The normal build command is pip install -r requirements.txt. For one approved evaluation build only, append && python scripts/run_ai_evaluation_build.py --run-live --interval-seconds 15. The wrapper executes the supplied evaluate_ai.py in the backend environment, paces the original 30 attempts, and prints only allowlisted synthetic result files as checksummed chunks. It never creates scan records. Failed cases are not retried or replaced. Restore the original build command after collecting the results. The wrapper's default mode only prepares fixtures and makes no model calls. Automated/assistant review is not a human sign-off; human review required by the kit must be identified honestly.

Kit correction: the supplied runner used the invalid CSV encoding name utf8-sig. This copy changes it to utf-8-sig only; all 30 synthetic cases, criteria, attempt counts and model-call logic remain unchanged.
