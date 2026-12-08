"""Chat templating applies to prompts only; receiver encodes raw completion text."""
import hashlib,json

def template_identity(tok):
    return hashlib.sha256(json.dumps(tok.chat_template,ensure_ascii=False,sort_keys=True).encode()).hexdigest()

def prompt_tokens(tok,prompt,template_kwargs=None):
    kwargs=dict(template_kwargs or {})
    if set(kwargs)&{'tokenize','add_generation_prompt','return_tensors','return_dict'}:
        raise ValueError('template kwargs cannot override protocol arguments')
    messages=[{'role':'user','content':prompt}]
    text=tok.apply_chat_template(messages,tokenize=False,add_generation_prompt=True,**kwargs)
    direct=list(tok.apply_chat_template(messages,tokenize=True,add_generation_prompt=True,**kwargs))
    encoded=list(tok.encode(text,add_special_tokens=False))
    if direct!=encoded:
        raise ValueError('chat template tokenize=True differs from rendered text encode(add_special_tokens=False)')
    return encoded,dict(chat_template_sha256=template_identity(tok),template_kwargs=kwargs,prompt_token_count=len(encoded),prompt_template_roundtrip_identical=True)

def completion_text(tok,ids):
    # Never silently discard a special token or clean up spaces.
    return tok.decode(ids,skip_special_tokens=False,clean_up_tokenization_spaces=False)

def completion_audit(tok,ids,text):
    received=list(tok.encode(text,add_special_tokens=False))
    mismatch=next((i for i,(a,b) in enumerate(zip(ids,received)) if a!=b),None)
    if mismatch is None and len(ids)!=len(received):mismatch=min(len(ids),len(received))
    return received,dict(text_token_roundtrip_identical=list(ids)==received,generated_tokens=len(ids),received_tokens=len(received),first_token_mismatch=mismatch,contains_replacement_character='\ufffd' in text)

