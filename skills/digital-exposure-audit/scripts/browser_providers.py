"""Browser-assisted self-audit: official entry points, no scraping or bypass."""
import webbrowser

PROVIDERS = {
    'hibp': ('https://haveibeenpwned.com/', 'Free interactive lookup; unattended verification not supported here.'),
    'mozilla': ('https://monitor.mozilla.org/', 'Account or ownership verification may be required.'),
    'fsecure': ('https://www.f-secure.com/en/identity-theft-checker', 'Detailed results may require email delivery.'),
}

def launch(provider, opener=None):
    """Open official page locally; do not submit identifiers or create accounts."""
    if provider not in PROVIDERS:
        raise ValueError('Unknown provider')
    url, note = PROVIDERS[provider]
    try:
        opened = (opener or webbrowser.open)(url)
    except (OSError, webbrowser.Error):
        opened = False
    return ('Browser opened; lookup not verified. ' if opened else 'Browser unavailable. ') + note

def coverage():
    return {name: 'Not assessed: '+note for name, (_, note) in PROVIDERS.items()}
