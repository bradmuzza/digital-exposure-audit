"""Sanitised scanner diagnostics; never echo provider bodies or identifiers."""
import re

def failure_reason(reason, diagnostics=None):
    reason=str(reason or '').lower()
    diagnostics=diagnostics or {}
    match=re.search(r'(?:http(?: error)?|status(?: code)?|response status)\s*[:=]?\s*(\d{3})',reason)
    code=diagnostics.get('http_status') or (int(match.group(1)) if match else None)
    suffix=f' (HTTP {code})' if type(code) is int and 100<=code<=599 else ''
    if diagnostics.get('captcha_required') or 'captcha' in reason:
        return 'Provider requires CAPTCHA verification'+suffix+'; automated check cannot conclude.'
    if 'challenge' in reason:
        return 'Provider device-check challenge blocked the lookup'+suffix+'; no account conclusion.'
    if code==429 or 'rate limit' in reason:
        return 'Provider rate limit'+suffix+'; retry later, not repeatedly.'
    if code in (401,403) or any(s in reason for s in ('forbidden','waf')):
        return 'Provider denied access'+suffix+'; no account conclusion.'
    if code==400:
        return 'Provider rejected the request (HTTP 400); account status is unknown.'
    if code is not None and code>=500:
        return 'Provider server error'+suffix+'; no account conclusion.'
    if 'time' in reason and 'out' in reason:
        return 'Request timed out; no account conclusion.'
    if code is not None:
        return 'Unexpected provider response'+suffix+'; no account conclusion.'
    return 'Service response could not be interpreted; no account conclusion.'

def inspect_atlassian(response):
    """Read diagnostic markers without changing the request or retrying it."""
    info={'http_status':response.status_code}
    try:
        data=response.json()
        errors=data.get('uiErrors',[]) if isinstance(data,dict) else []
        info['captcha_required']=any(isinstance(e,dict) and
            (e.get('key')=='captcha' or e.get('error')=='signup.captcha.response.required.error') for e in errors)
    except (ValueError,TypeError):
        pass
    return info
