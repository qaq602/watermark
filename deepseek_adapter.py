"""Hosted DeepSeek generation; local tokenizer is only for authentication features.

Uses the standard library, never downloads model weights, and never exports keys.
The caller owns the trusted canonical tokenizer; it is NOT DeepSeek's tokenizer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
from http.client import HTTPException
from email.utils import parsedate_to_datetime
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG = ROOT / 'deepseek.local.json'
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def strict_api_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON field')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-finite JSON value')))


class DeepSeekAPIError(RuntimeError):
    """Safe diagnostic: HTTP bodies/headers and credentials are never included."""


@dataclass(frozen=True)
class APIConfig:
    api_key: str = field(repr=False)
    model: str = 'deepseek-v4-flash'
    base_url: str = 'https://api.deepseek.com'
    temperature: float = .7
    timeout_seconds: float = 120.
    max_retries: int = 2

    def public(self):
        return dict(backend='deepseek', model_requested=self.model, base_url=self.base_url,
                    temperature=self.temperature, thinking='disabled', top_p_effective=1.0,
                    top_k=None, repetition_penalty=None, seed_supported=False,
                    timeout_seconds=self.timeout_seconds, max_retries=self.max_retries,
                    canonical_tokenizer='locally registered authentication tokenizer',
                    model_version_note='V4 Flash alias may route to a newer provider version')


def load_config(args=None, *, require_key=False):
    path = Path(getattr(args, 'api_config', None) or DEFAULT_CONFIG).expanduser().resolve()
    value = {}
    if path.exists():
        try:
            value = strict_api_json(path.read_text(encoding='utf-8-sig'))
        except (ValueError, OSError, UnicodeError, RecursionError):
            raise ValueError('Invalid DeepSeek configuration JSON; see deepseek_config.example.json') from None
    if not isinstance(value, dict) or set(value) - {
            'api_key', 'model', 'base_url', 'temperature', 'timeout_seconds', 'max_retries'}:
        raise ValueError('Unsupported DeepSeek config fields; see deepseek_config.example.json')
    key = os.environ.get('DEEPSEEK_API_KEY') or value.get('api_key', '')
    model = getattr(args, 'api_model', None) or value.get('model', 'deepseek-v4-flash')
    base = value.get('base_url', 'https://api.deepseek.com')
    temp = value.get('temperature', .7)
    timeout = value.get('timeout_seconds', 120.)
    retries = value.get('max_retries', 2)
    if not isinstance(key, str):
        raise ValueError('DeepSeek API key must be an ASCII string')
    key = key.strip()
    if any(not 33 <= ord(c) <= 126 for c in key):
        raise ValueError('DeepSeek API key must contain printable ASCII characters without spaces')
    if require_key and not key:
        raise ValueError(f'Fill api_key on line 2 of {path}, or set DEEPSEEK_API_KEY')
    if not isinstance(model, str) or not model.strip() or any(c.isspace() for c in model):
        raise ValueError('DeepSeek model must be a nonempty model ID')
    if not isinstance(base, str):
        raise ValueError('Invalid DeepSeek base_url')
    url = urlsplit(base)
    if (url.scheme != 'https' or url.netloc != 'api.deepseek.com'
            or url.path.rstrip('/') not in ('', '/v1') or url.query or url.fragment):
        raise ValueError('Use the official https://api.deepseek.com base URL, optionally with /v1')
    for number, label, lo, hi in ((temp, 'temperature', 0, 2), (timeout, 'timeout_seconds', 1, 600)):
        if (type(number) not in (int, float) or not math.isfinite(number) or not lo <= number <= hi):
            raise ValueError(f'{label} must be between {lo} and {hi}')
    if type(retries) is not int or not 0 <= retries <= 5:
        raise ValueError('max_retries must be an integer between 0 and 5')
    return APIConfig(key, model, base.rstrip('/'), temp, timeout, retries)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DeepSeekGenerator:
    def __init__(self, model_path=None, *, config=None, tokenizer=None, opener=None, sleep=time.sleep):
        self.config = config if config is not None else load_config(require_key=True)
        if not self.config.api_key:
            raise ValueError('DeepSeek API key is empty')
        if tokenizer is None:
            from qwen_adapter import load_tokenizer
            tokenizer = load_tokenizer(model_path)
        self.tokenizer = tokenizer
        self._open = opener or build_opener(NoRedirect()).open
        self._sleep = sleep

    def _request(self, payload):
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        start = time.perf_counter()
        last_status = None
        for attempt in range(self.config.max_retries + 1):
            delay = min(2 ** attempt, 8)
            request = Request(self.config.base_url + '/chat/completions', data=encoded, method='POST',
                              headers={'Authorization': 'Bearer ' + self.config.api_key,
                                       'Content-Type': 'application/json', 'Accept': 'application/json'})
            try:
                with self._open(request, timeout=self.config.timeout_seconds) as response:
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise DeepSeekAPIError('DeepSeek response exceeded the allowed size')
                try:
                    result = strict_api_json(raw)
                except (ValueError, UnicodeError, RecursionError):
                    raise DeepSeekAPIError('DeepSeek returned invalid JSON') from None
                return result, dict(attempts=attempt + 1, retries=attempt,
                                    last_retry_http_status=last_status,
                                    generation_seconds=time.perf_counter() - start)
            except HTTPError as exc:
                status = exc.code
                retry_after = exc.headers.get('Retry-After') if exc.headers else None
                exc.close()
                last_status = status
                if status not in (429, 500, 502, 503, 504) or attempt == self.config.max_retries:
                    raise DeepSeekAPIError(f'DeepSeek request failed: HTTP {status}; attempts={attempt + 1}') from None
                if retry_after:
                    try:
                        wait = float(retry_after)
                    except ValueError:
                        try:
                            wait = parsedate_to_datetime(retry_after).timestamp() - time.time()
                        except (ValueError, TypeError, OverflowError):
                            wait = 0
                    if not math.isfinite(wait) or wait > 60:
                        raise DeepSeekAPIError('DeepSeek requested a long retry delay; resume the batch later') from None
                    delay = max(delay, wait)
            except (URLError, TimeoutError, OSError, HTTPException):
                if attempt == self.config.max_retries:
                    raise DeepSeekAPIError(f'DeepSeek network request failed; attempts={attempt + 1}') from None
            self._sleep(delay)
        raise AssertionError('unreachable retry state')

    def generate(self, prompt, *, max_new_tokens=512, seed=None, greedy=False):
        if greedy:
            raise ValueError('--greedy is not supported by this API backend; temperature=0 is not a determinism guarantee')
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError('prompt must be a nonempty string')
        if type(max_new_tokens) is not int or not 1 <= max_new_tokens <= 393216:
            raise ValueError('DeepSeek output budget must be 1..393216 provider tokens')
        payload = dict(model=self.config.model, messages=[dict(role='user', content=prompt)],
                       stream=False, max_tokens=max_new_tokens, temperature=self.config.temperature,
                       thinking=dict(type='disabled'))
        result, timing = self._request(payload)
        if not isinstance(result, dict) or not isinstance(result.get('choices'), list) or len(result['choices']) != 1:
            raise DeepSeekAPIError('DeepSeek response must contain exactly one completion choice')
        choice = result['choices'][0]
        if not isinstance(choice, dict) or not isinstance(choice.get('message'), dict):
            raise DeepSeekAPIError('DeepSeek response has no valid assistant message')
        message = choice['message']
        body = message.get('content')
        if body is None:
            body = ''
        if not isinstance(body, str):
            raise DeepSeekAPIError('DeepSeek final content must be text')
        reason = choice.get('finish_reason')
        if not isinstance(reason, str) or reason not in {'stop', 'length', 'content_filter', 'tool_calls', 'insufficient_system_resource', 'aborted'}:
            raise DeepSeekAPIError('DeepSeek response has an unsupported finish_reason')
        natural = bool(reason == 'stop' and body.strip() and not message.get('refusal')
                       and not message.get('tool_calls') and message.get('role') == 'assistant')
        usage = result.get('usage') or {}
        if not isinstance(usage, dict):
            raise DeepSeekAPIError('DeepSeek usage must be an object')
        # Allowlisted scalar metadata prevents accidentally persisting headers or secret data.
        usage = {k: v for k, v in usage.items() if k in {
            'prompt_tokens', 'completion_tokens', 'total_tokens',
            'prompt_cache_hit_tokens', 'prompt_cache_miss_tokens'} and type(v) is int and v >= 0}
        returned_model = result.get('model')
        if not isinstance(returned_model, str) or not returned_model:
            raise DeepSeekAPIError('DeepSeek response has no model identifier')
        ids = list(self.tokenizer.encode(body, add_special_tokens=False))
        return body, dict(
            scope='actual hosted API call; provider token IDs/logits are not available', backend='deepseek',
            completion_kind='api_stop' if natural else ('api_length' if reason == 'length' else 'api_incomplete'),
            natural_completion=natural, api_natural_stop=natural, natural_eos=False,
            api_finish_reason=reason, reached_safety_limit=reason == 'length',
            model_requested=self.config.model, model_returned=returned_model,
            provider_response_id=result.get('id') if isinstance(result.get('id'), str) else None,
            provider_created=result.get('created') if type(result.get('created')) is int else None,
            provider_system_fingerprint=result.get('system_fingerprint') if isinstance(result.get('system_fingerprint'), str) else None,
            provider_usage=usage, requested_max_new_tokens=max_new_tokens,
            canonical_visible_tokens=len(ids), provider_token_ids_available=False,
            seed_requested=seed, seed_sent_to_provider=False,
            refusal_present=bool(message.get('refusal')), tool_calls_present=bool(message.get('tool_calls')),
            reasoning_content_included_in_body=False,
            sampling=self.config.public(), **timing,
            measurement_scope='API wall time includes network, queue, inference and retries; excludes local tokenization',
            watermark_grouping=False, watermark_soft_bias=False, watermark_logits_processor=False,
            eos_suppressed=False, forced_eos_at_safety_limit=False)
