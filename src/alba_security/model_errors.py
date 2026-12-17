"""Fixed, non-sensitive diagnostics for the server-only AI boundary."""
from openai import APIConnectionError, APIStatusError, APITimeoutError


def safe_generation_failure(error, *, phase="provider"):
    # Classify using SDK types/statuses only. Never return arbitrary provider text.
    if isinstance(error, APITimeoutError):
        return "AI_PROVIDER_TIMEOUT", "The AI provider timed out. Retry shortly"
    if isinstance(error, APIConnectionError):
        return "AI_PROVIDER_CONNECTION", "The backend could not connect to the AI provider"
    if isinstance(error, APIStatusError):
        status = error.status_code
        if status == 401:
            return "AI_PROVIDER_AUTH", "The AI provider rejected the backend API key. Check the key privately in Render"
        if status == 403:
            return "AI_PROVIDER_PERMISSION", "The configured API account is not permitted to use this AI service or model"
        if status == 404:
            return "AI_MODEL_UNAVAILABLE", "The configured model is unavailable to this API account. Check OPENAI_MODEL and model access"
        if status == 429:
            if getattr(error, "code", None) == "insufficient_quota":
                return "AI_PROVIDER_QUOTA", "The AI API account has insufficient quota. Check API billing and project limits"
            return "AI_PROVIDER_RATE_LIMIT", "The AI provider rate limit was reached. Retry shortly"
        if status in (400, 422):
            return "AI_PROVIDER_REQUEST", "The AI provider rejected the request format or model settings"
        if status >= 500:
            return "AI_PROVIDER_UNAVAILABLE", "The AI provider is temporarily unavailable. Retry later"
        return "AI_PROVIDER_REJECTED", "The AI provider rejected this generation request"
    if phase == "incomplete_response":
        return "AI_RESPONSE_INCOMPLETE", "The AI provider returned an incomplete response"
    if phase == "response_validation":
        return "AI_RESPONSE_INVALID", "The LLM did not return a valid evidence-based summary"
    return "AI_GENERATION_FAILED", "AI generation failed before a validated summary was available"
