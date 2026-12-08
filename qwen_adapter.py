"""Ordinary local Qwen generation: EOS enabled, no watermark logits processor."""
from pathlib import Path
import time

import bootstrap  # noqa: F401
from token_protocol import prompt_tokens


def load_tokenizer(model_path):
    if not model_path or not Path(model_path).expanduser().is_dir():
        raise ValueError('Authentication tokenizer directory does not exist; supply --tokenizer-path')
    from transformers import AutoTokenizer
    try:
        tokenizer = AutoTokenizer.from_pretrained(str(Path(model_path).expanduser().resolve()),
                                                local_files_only=True, trust_remote_code=False)
    except (OSError, ValueError, KeyError):
        raise ValueError('Cannot load local authentication tokenizer; retain tokenizer.json, tokenizer_config.json and referenced vocabulary files') from None
    ids = list(tokenizer.get_vocab().values())
    if not ids or any(type(i) is not int or not 0 <= i < 151936 for i in ids):
        raise ValueError('Tokenizer IDs exceed the registered 151936-ID feature preset')
    return tokenizer


def split_completion(raw, eos_ids, limit):
    natural = bool(raw and raw[-1] in eos_ids)
    if not natural and len(raw) != limit:
        raise ValueError('generation stopped without EOS before the safety limit')
    return (raw[:-1] if natural else raw), ('eos' if natural else 'max_new_tokens')


class QwenGenerator:
    def __init__(self, model_path, *, device='auto', dtype='auto'):
        import torch
        from transformers import AutoModelForCausalLM
        self.torch = torch
        self.device = ('cuda' if torch.cuda.is_available() else 'cpu') if device == 'auto' else device
        if self.device.startswith('cuda') and not torch.cuda.is_available():
            raise ValueError('CUDA requested but unavailable')
        chosen = ('float16' if self.device.startswith('cuda') else 'float32') if dtype == 'auto' else dtype
        self.tokenizer = load_tokenizer(model_path)
        self.model = AutoModelForCausalLM.from_pretrained(
            str(Path(model_path).resolve()), local_files_only=True, trust_remote_code=False,
            torch_dtype=getattr(torch, chosen)).to(self.device).eval()
        self.dtype = chosen
        eos = self.model.generation_config.eos_token_id
        if eos is None:
            eos = self.tokenizer.eos_token_id
        self.eos = [eos] if isinstance(eos, int) else list(eos or [])
        if not self.eos:
            raise ValueError('model has no registered EOS IDs')

    def sync(self):
        if self.device.startswith('cuda'):
            self.torch.cuda.synchronize(self.device)

    def generate(self, prompt, *, max_new_tokens=512, seed=20261019, greedy=False):
        ids, prompt_audit = prompt_tokens(self.tokenizer, prompt, {})
        if len(ids) + max_new_tokens > self.model.config.max_position_embeddings:
            raise ValueError('prompt plus safety limit exceeds model context; no silent truncation')
        batch = self.torch.tensor([ids], device=self.device)
        mask = self.torch.ones_like(batch)
        self.torch.manual_seed(seed)
        pad_id = self.tokenizer.pad_token_id
        kwargs = dict(max_new_tokens=max_new_tokens, min_new_tokens=0, min_length=0,
                      do_sample=not greedy, eos_token_id=self.eos,
                      pad_token_id=self.eos[0] if pad_id is None else pad_id,
                      forced_eos_token_id=None, forced_bos_token_id=None,
                      repetition_penalty=1.1, use_cache=True,
                      return_dict_in_generate=True, output_scores=False)
        if not greedy:
            kwargs.update(temperature=.7, top_k=20, top_p=.8)
        self.sync()
        start = time.perf_counter()
        with self.torch.inference_mode():
            result = self.model.generate(input_ids=batch, attention_mask=mask, **kwargs)
        self.sync()
        elapsed = time.perf_counter() - start
        raw = result.sequences[0, len(ids):].tolist()
        visible_ids, kind = split_completion(raw, self.eos, max_new_tokens)
        natural = kind == 'eos'
        text = self.tokenizer.decode(visible_ids, skip_special_tokens=False,
                                     clean_up_tokenization_spaces=False)
        canonical_ids = self.tokenizer.encode(text, add_special_tokens=False)
        return text, dict(
            scope='actual local model call, not a synthetic protocol fixture',
            completion_kind='eos' if natural else 'max_new_tokens',
            natural_eos=natural, reached_safety_limit=not natural,
            requested_max_new_tokens=max_new_tokens, seed=seed,
            model_generated_tokens_including_eos=len(raw),
            visible_raw_model_tokens=len(visible_ids),
            canonical_visible_tokens=len(canonical_ids),
            generated_ids_equal_canonical_ids=list(canonical_ids) == visible_ids,
            generation_seconds=elapsed, includes_prefill=True,
            prompt_audit=prompt_audit, device=self.device, dtype=self.dtype,
            watermark_grouping=False, watermark_soft_bias=False,
            watermark_logits_processor=False, eos_suppressed=False,
            forced_eos_at_safety_limit=False,
            sampling=dict(greedy=greedy, temperature=None if greedy else .7,
                          top_k=None if greedy else 20, top_p=None if greedy else .8,
                          repetition_penalty=1.1))

