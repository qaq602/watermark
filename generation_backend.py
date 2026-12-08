"""Generation selection and completion eligibility, shared by every entry point."""
from pathlib import Path


def add_generation_options(parser):
    parser.add_argument('--backend', choices=['deepseek', 'qwen'], default=None,
                        help='default: DeepSeek hosted API; qwen retains the historical local baseline')
    parser.add_argument('--api-config', help='local DeepSeek JSON config path; never pass the API key as a CLI argument')
    parser.add_argument('--api-model', help='override the model ID in the local DeepSeek config')


def selected_backend(args):
    return getattr(args, 'backend', None) or 'deepseek'


def backend_config(args):
    if selected_backend(args) == 'qwen' or getattr(args, 'fixture', False):
        return None
    from deepseek_adapter import load_config
    return load_config(args).public()


def make_generator(args, *, tokenizer=None):
    if selected_backend(args) == 'deepseek':
        if getattr(args, 'fixture', False):
            raise ValueError('Fixture tests must not call a hosted API')
        if getattr(args, 'greedy', False):
            raise ValueError('--greedy is available only with --backend qwen')
        from deepseek_adapter import DeepSeekGenerator, load_config
        return DeepSeekGenerator(args.model_path, config=load_config(args, require_key=True), tokenizer=tokenizer)
    from qwen_adapter import QwenGenerator
    return QwenGenerator(args.model_path, device=args.device, dtype=args.dtype)


def natural_completion(generation):
    if generation.get('backend') == 'deepseek':
        return (generation.get('completion_kind') == 'api_stop'
                and generation.get('api_finish_reason') == 'stop'
                and generation.get('api_natural_stop') is True
                and not generation.get('refusal_present') and not generation.get('tool_calls_present'))
    return generation.get('natural_eos') is True


def real_natural_row(row):
    generation = row.get('generation', {})
    if generation.get('backend') == 'deepseek' and not all(
            isinstance(generation.get(k), str) and generation[k] for k in ('model_requested', 'model_returned')):
        return False
    return (natural_completion(generation) and
            ((row.get('scope') == 'actual_api_model' and generation.get('backend') == 'deepseek')
             or (row.get('scope') == 'actual_local_model' and generation.get('backend') != 'deepseek')))


def apply_local_settings(args, settings):
    args.model_path = args.model_path or settings['model_path']
    if hasattr(args, 'backend'):
        args.backend = args.backend or settings.get('backend', 'qwen')
        args.api_config = args.api_config or settings.get('api_config')
    args.key_dir = args.key_dir or str(Path(settings['data_root']) / 'keys')


def preflight_generation(args):
    """Fail before a long batch or existing corpus is touched when credentials are missing."""
    if not getattr(args, 'fixture', False) and selected_backend(args) == 'deepseek':
        from deepseek_adapter import load_config
        load_config(args, require_key=True)
        budget = getattr(args, 'max_new_tokens', 512)
        if type(budget) is not int or not 1 <= budget <= 393216:
            raise ValueError('DeepSeek --max-new-tokens must be 1..393216 provider tokens')
        if getattr(args, 'greedy', False):
            raise ValueError('--greedy is available only with --backend qwen')
    blocks = getattr(args, 'block_tokens', 64)
    if type(blocks) is not int or not 1 <= blocks <= 5586:
        raise ValueError('--block-tokens must be 1..5586')
