"""Self-contained private dashboard with every recorded service outcome."""
import base64
from collections import Counter
from html import escape as e
import json
from pathlib import Path
from urllib.parse import urlsplit
from readable_report import build, markdown, plain_text, account_rows, account_csv, display_time, risk_rows

LABELS = ['Overview', 'Actions to take', 'Breach findings', 'All account checks',
          'Exact searches', 'Check coverage', 'Risk indicators', 'Limits and testing', 'Passwords and changes']
NAV=[('section-0','Overview'),('email-accounts','Email account list'),('section-8','Passwords and changes')]+[('section-'+str(i),label if i!=3 else 'All service outcomes') for i,label in enumerate(LABELS) if i not in (0,8)]
SITE_LABELS = {'candidate':'Possible account', 'not_found':'No signal returned',
               'unavailable':'Unavailable', 'skipped':'Skipped', 'not_applicable':'Invalid username format'}
PROVIDERS = {'sherlock':'Sherlock · username', 'user-scanner':'User Scanner · email'}

# Short explanations of the same incident reports cited in readable_report.py.
# They describe the incident, never the contents of an individual's record.
SHORT_INCIDENTS = {
    'SynthientCredentialStuffingThreatData': 'Old email addresses and passwords from earlier leaks were combined into lists used to try reused passwords on other websites.',
    'LinkedInScrape': 'Public LinkedIn profile details, including names and job information, were copied and circulated online.',
    'Twitter200M': 'Email addresses were linked to public Twitter profiles. The combined list was later shared on a hacking forum.',
    'PDL': 'A database containing names, contact details and work history was left publicly accessible on an unsecured server.',
    'Zynga': 'Data was stolen from the games company behind Words with Friends in 2019. It included email addresses and stored password records.',
    'Collection1': 'A large collection of email addresses and passwords from older leaks was shared online. The name refers to that collection.',
    'OnlinerSpambot': 'Files containing email addresses and some passwords were exposed on a server used to send spam.',
    'ExploitIn': 'Older stolen email addresses and passwords were combined into a list used to try signing in to other websites.',
    'LinkedIn': 'LinkedIn account data was stolen in 2012. Email addresses and password records leaked. Many of the passwords were later cracked.',
}


def simple_actions(data):
    values=data['personal_inputs']; out=[]
    if values['password']=='found' or values['email_credentials_exposed'] is True or values['passwords_unique'] is False:
        out.append(('Replace affected or reused passwords', 'Change any password you still use from a leak or use on more than one site. Start with your email account. Save a unique password for each service in a password manager.'))
    if values['email_identity_or_financial_exposed'] is True:
        out.append(('Protect any listed bank or identity details', 'Contact the relevant bank or organisation through its official app or phone number. Ask what protection or replacement steps are needed.'))
    if values['mfa_enabled'] is not True:
        out.append(('Add an extra sign-in step', 'Open the security settings for your email and other important accounts. Turn on two-factor authentication with an authenticator app if it’s available. Save the recovery codes somewhere safe.'))
    if any(s['status']=='candidate' for s in account_rows(data)):
        out.append(('Review the accounts you recognise', 'Open the official service and check that the account is yours. Secure accounts you use. Save anything important before closing an unused account.'))
    if any(c['kind']=='search' and c['status']=='completed' and c.get('results') for c in data['checks']) and not (values['public_contact_exposed'] or values['public_sensitive_exposed']):
        out.append(('Review the public listings', 'Check whether each result refers to you. If a page shows something you want kept private, ask the site owner to remove it and check the page again.'))
    if values['public_contact_exposed'] is True or values['public_sensitive_exposed'] is True:
        out.append(('Remove information you want kept private', 'Ask the website owner to remove or correct your information. Then check the search engine’s removal options for any remaining search listing.'))
    if values['email_breaches']:
        out.append(('Watch for convincing scam messages', 'Leaked names and account details can make fake messages look real. Open the official app or website yourself when an unexpected message asks you to sign in or pay.'))
    return out or [('Review your coverage', 'Open Details to see which checks ran and whether any are missing. Keep checking your important accounts for unfamiliar activity.')]


def quantity(count, noun):
    if count == 1:
        return f'1 {noun}'
    suffix = 'es' if noun.endswith('match') else 's'
    return f'{count} {noun}{suffix}'


def public_results(checks):
    searches = [c for c in checks if c['kind'] == 'search']
    finished = [c for c in searches if c['status'] == 'completed']
    total = sum(len(c['results']) for c in finished)
    if not finished:
        headline = 'Unknown'
        intro = 'No public searches were completed. Public search visibility is unknown.'
    elif total:
        headline = quantity(total, 'listing')
        intro = 'These pages appeared in search results. A listing alone cannot tell you whether the information is yours.'
    else:
        headline = 'No listings returned'
        intro = 'The completed searches returned no listings. Other pages may still contain your information.'
    if finished and len(finished) != len(searches):
        intro += ' Some searches could not be completed.'
    if searches:
        intro += (' The planned searches use exact phrases or filters, often called “Google dorking”.'
                  ' The search provider was the assistant’s web search. Google was not checked directly.')
    labels = {'Exact email visibility': 'Your email address', 'Public PDF documents': 'PDF documents',
              'Public spreadsheets': 'Excel spreadsheets', 'Exact username visibility': 'Your username',
              'Owned website visibility': 'Your website'}
    rows = []
    for index, check in enumerate(searches):
        title = labels.get(check['name'], check['name'])
        results = check.get('results', []) if check['status'] == 'completed' else []
        outcome = quantity(len(results), 'listing') if check['status'] == 'completed' else 'Not checked'
        hits = []
        for hit in results:
            source = link(hit['title'].strip() or 'Open source page', hit['url'])
            note = ('The searched detail appeared on the source page.' if hit['verification'] == 'source_verified'
                    else 'Search listing only. The source page was not verified.')
            hits.append('<li>' + (source or e(hit['title'])) + '<p>' + note + '</p></li>')
        items = '<ul class="simple-hits">' + ''.join(hits) + '</ul>' if hits else ''
        rows.append(f'<li><div><a href="#search-{index}">{e(title)}</a><span>{outcome}</span></div>{items}</li>')
    listing = '<ul class="simple-searches">' + ''.join(rows) + '</ul>' if rows else ''
    return headline, ('<section id="summary-search" class="simple-section"><h2>What’s public online?</h2>'
                      f'<p>{intro}</p>{listing}<a class="more" href="#section-4">See exact searches and sources →</a></section>')


def simple_summary(data):
    """Show only observed findings. Keep raw identifiers in the private Details view."""
    checks = data['checks']
    sites = [s for s in account_rows(data) if s['provider'] == 'user-scanner']
    candidates = sorted((s for s in sites if s['status'] == 'candidate'), key=lambda s: s['site'].casefold())
    names = ''
    if candidates:
        account_result = quantity(len(candidates), 'possible match')
        account_intro = ('These services may have an account linked to your email. '
                         'Only you can confirm ownership. A match does not mean someone broke in.')
        names = '<ul class="simple-accounts">' + ''.join(
            '<li>' + (link(s['site'], s.get('url', '')) or e(s['site'])) + '</li>' for s in candidates) + '</ul>'
    elif any(s['status'] == 'not_found' for s in sites):
        account_result = 'No matches returned'
        account_intro = 'The services that responded returned no matches. You may still have accounts elsewhere.'
    else:
        account_result = 'Unknown'
        account_intro = 'No usable email account results were available.'
    if any(s['status'] in ('unavailable', 'skipped') for s in sites) and account_result != 'Unknown':
        account_intro += ' Some services could not be checked.'
    accounts = ('<section id="summary-accounts" class="simple-section"><h2>Accounts found via email</h2>'
                f'<p>{account_intro}</p>{names}<a class="more" href="#email-accounts">How these matches were checked →</a></section>')

    emails = [c for c in checks if c['kind'] == 'email']
    completed = [c for c in emails if c['status'] == 'completed']
    incidents = {b['url']: b for c in completed for b in c['breaches']}
    if incidents:
        breach_result = quantity(len(incidents), 'incident')
        intro = ('Have I Been Pwned lists your email in the incidents below. '
                 'The information shown covers each leak as a whole. Your own details may differ.')
    elif completed:
        breach_result = 'No incidents listed'
        intro = 'Have I Been Pwned listed no incidents for the addresses it checked. Some leaks go unreported.'
    else:
        breach_result = 'Unknown'
        intro = 'Your breach history is unknown because no email breach check finished.'
    if completed and len(completed) != len(emails):
        intro += ' Some email addresses could not be checked.'
    password_note = {
        'unchecked': 'Your current passwords have not been checked.',
        'found': 'You reported finding a password in leaked data. Replace it everywhere you still use it.',
        'not_found': 'You reported that a privately checked password was absent from the collection. It could still be at risk.'
    }[data['personal_inputs']['password']]
    rows = []
    for breach in incidents.values():
        slug = urlsplit(breach['url']).path.rsplit('/', 1)[-1]
        explanation = SHORT_INCIDENTS.get(slug, 'The email was listed in this incident. Open the incident report for more on what happened.')
        categories = ', '.join(breach['data_classes'])
        title = link(breach['title'], breach['url']) or e(breach['title'])
        rows.append(f'<li><h3>{title}</h3><p>{e(explanation)}</p><p class="categories"><strong>Reported data</strong> · {e(categories)}</p></li>')
    cards = '<ul class="simple-breaches">' + ''.join(rows) + '</ul>' if rows else ''
    breaches = ('<section id="summary-breaches" class="simple-section"><h2>Possible data breaches</h2>'
                f'<p>{intro}</p>{cards}<p class="plain-note">{password_note}</p>'
                '<a class="more" href="#section-2">See full incident reports →</a></section>')

    search_result, search = public_results(checks)
    recommendations = simple_actions(data)
    steps = ''.join(f'<li><h3>{e(title)}</h3><p>{e(body)}</p></li>' for title, body in recommendations)
    actions = ('<section id="summary-actions" class="simple-section"><h2>What to fix and how</h2>'
               f'<ol class="simple-actions">{steps}</ol><a class="more" href="#section-8">Password advice →</a>'
               '<a class="more" href="#section-1">Open the full checklist →</a></section>')
    links = [('accounts', 'Accounts via email', account_result), ('breaches', 'Data leaks', breach_result),
             ('search', 'Public searches', search_result), ('actions', 'What to do', quantity(len(recommendations), 'step'))]
    overview = '<div class="shortcuts">' + ''.join(
        f'<a href="#summary-{key}">{title}<strong>{value}</strong></a>' for key, title, value in links) + '</div>'
    return overview + accounts + breaches + search + actions


def email_accounts(data):
    sites=[s for s in account_rows(data) if s['provider']=='user-scanner']
    candidates=[s for s in sites if s['status']=='candidate']
    browser_count=sum(s.get('method')=='visible-browser-result' for s in candidates)
    scanner_count=len(candidates)-browser_count
    counts=Counter(s['status'] for s in sites)
    intro=('<p><strong>'+str(len(candidates))+' possible email-linked accounts:</strong> '+str(scanner_count)+' reported by User Scanner'+
        (' and '+str(browser_count)+' from retained browser observations' if browser_count else '')+'. Username matches are excluded from this list.</p>'
        '<p>Your total number of accounts is still unknown. Confirm the services you recognise; no signal, a skipped check or a blocked website does not prove that you have no account.</p>'
        '<p class="muted">'+str(len(sites))+' email-service entries: '+str(counts['candidate'])+' possible accounts, '+str(counts['not_found'])+' no signal, '+str(counts['unavailable'])+' unavailable and '+str(counts['skipped'])+' notification checks skipped.</p>')
    if not sites:intro='<p>No email-account check results were supplied. Request an email audit to run User Scanner; Sherlock checks usernames only.</p>'
    cards=[]
    ordered=sorted(candidates,key=lambda s:s['site'].casefold())
    index='<ul class="email-index">'+''.join('<li><a href="#email-account-'+str(i)+'">'+e(s['site'])+'</a></li>' for i,s in enumerate(ordered))+'</ul>' if ordered else ''
    for i,s in enumerate(ordered):
        browser=s.get('method')=='visible-browser-result'
        source='Retained browser observation' if browser else 'User Scanner email check'
        body='<p><strong>'+source+'</strong> · ownership not confirmed</p><p>'+e(s['reason'])+'</p>'
        body+='<p class="muted">'+('Evidence recorded: ' if browser else 'Observed: ')+e(display_time(s['observed_at']))+' · '+e(s['check_id'])+'</p>'
        if s.get('previous_reason'):body+='<p class="muted">Earlier tool result: '+e(s['previous_reason'])+'</p>'
        body+=link('Open official service',s.get('source_url',s.get('url','')))
        cards.append('<article id="email-account-'+str(i)+'" class="finding email-card"><h3>'+e(s['site'])+'</h3>'+body+'</article>')
    if sites and not candidates:intro+='<p>No positive email-account signals were returned in this snapshot. Review unavailable and skipped services in the full outcome table.</p>'
    return intro+index+'<div class="card-grid">'+''.join(cards)+'</div>'

def link(label, url):
    try:
        u=urlsplit(url)
        valid=u.scheme=='https' and u.hostname and not u.username and not u.password
    except (TypeError, ValueError): valid=False
    if not valid:return ''
    return '<a href="'+e(url,quote=True)+'" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">'+e(label)+' ↗</a>'

def download(label, filename, content, mime):
    encoded=base64.b64encode(content.encode()).decode('ascii')
    return '<a download="'+e(filename,quote=True)+'" href="data:'+mime+';base64,'+encoded+'">'+e(label)+'</a>'

def service_table(data):
    sites=account_rows(data); counts=Counter(s['status'] for s in sites)
    totals=''.join('<div><strong>'+str(counts[state])+'</strong><span>'+e(label)+'</span></div>' for state,label in SITE_LABELS.items())
    rows=[]
    for s in sites:
        source=PROVIDERS.get(s['provider'],s['provider'])
        if s.get('method')=='visible-browser-result': source+=' + browser observation'
        stamp=('Browser evidence recorded: ' if s.get('method')=='visible-browser-result' else 'Observed: ')+display_time(s['observed_at'])
        details='<p>'+e(s['reason'])+'</p>'
        details+='<p class="muted">'+e(stamp)+'<br>Check reference: '+e(s['check_id'])+'</p>'
        if s.get('previous_reason'): details+='<p><strong>Earlier tool result:</strong> '+e(s['previous_reason'])+'</p>'
        url=s.get('source_url',s.get('url',''))
        details+=link('Open recorded source',url)
        search=' '.join([s['site'],source,SITE_LABELS[s['status']],s['reason'],s.get('previous_reason','')]).casefold()
        rows.append('<tr class="service-row" data-status="'+e(s['status'])+'" data-provider="'+e(s['provider'])+'" data-search="'+e(search,quote=True)+'">'
            '<th scope="row">'+e(s['site'])+'</th><td>'+e(source)+'</td><td><span class="state '+e(s['status'])+'">'+e(SITE_LABELS[s['status']])+'</span></td>'
            '<td><details class="service-detail"><summary>Reason and source</summary>'+details+'</details></td></tr>')
    return '<p>Every service is included here. A possible account needs your confirmation; a failed check does not establish that no account exists. Skipped notification checks and invalid usernames are listed separately.</p><div class="service-totals">'+totals+'''</div>
<div class="account-controls"><label>Find a service or reason<input type="search" id="account-search" placeholder="Try Instagram, CAPTCHA or timeout"></label>
<label>Outcome<select id="account-status"><option value="all">All outcomes</option>'''+''.join('<option value="'+s+'">'+e(label)+'</option>' for s,label in SITE_LABELS.items())+'''</select></label>
<label>Tool<select id="account-provider"><option value="all">Both tools</option><option value="sherlock">Sherlock · username</option><option value="user-scanner">User Scanner · email</option></select></label>
<button type="button" id="account-reset">Reset filters</button></div>
<p id="account-count" role="status">Showing '''+str(len(sites))+' of '+str(len(sites))+''' service entries</p>
<div class="table-scroll" tabindex="0" role="region" aria-label="Every service outcome"><table><thead><tr><th scope="col">Service</th><th scope="col">How it was checked</th><th scope="col">Outcome</th><th scope="col">What happened</th></tr></thead><tbody>'''+''.join(rows)+'''</tbody></table></div>
<p id="account-empty" hidden>No services match these filters. Reset the filters to see every outcome.</p>
<p class="muted">Ownership is unconfirmed for scanner matches. No account signal adds risk points by itself.</p>'''

CSS = '''

:root{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#171717;background:#eef2f9;color-scheme:light;font-size:16px;--blue:#315b98;--blue-soft:#e7effc;--coral:#a74430;--coral-soft:#fce8e1;--lilac:#6741a4;--lilac-soft:#eee6fa;--amber:#855316;--amber-soft:#fff0cf;--border:#cfdae9;--muted:#47556a;--glass-surface:linear-gradient(125deg,#fffffff5,#ffffffd9 65%,#f5f9fff0);--glass-rim:#ffffffd9;--glass-shadow:0 12px 32px #243e6212,inset 0 2px 2px #fff,inset 0 -1px 2px #c8d8ef80}
*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;line-height:1.6;min-height:100vh;background:linear-gradient(130deg,#d5e2f2 0%,#e9e8f1 42%,#e9f0f8 68%,#dce7f4 100%)}a{color:var(--blue);text-underline-offset:4px;overflow-wrap:anywhere}button,input,select{font:inherit}button,select,input[type=search]{border:1px solid #8fa5c3;border-radius:8px;padding:8px 12px;min-height:44px;background:#fffffff5;color:#171717;box-shadow:inset 0 2px 2px #d3dfed40,0 1px 0 #fff}button,select,summary{cursor:pointer}input[type=checkbox]{width:20px;height:20px;accent-color:var(--blue);vertical-align:middle;margin-right:8px}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,.table-scroll:focus-visible{outline:3px solid #234b86;outline-offset:4px}.wrap{max-width:1440px;margin:auto;padding:32px}
h1,h2,h3{color:#171717}h1{font-size:52px;font-weight:750;letter-spacing:-2px;line-height:1.08;margin:0 0 20px;max-width:640px}h2{font-size:28px;line-height:1.2;margin:0 0 20px;letter-spacing:-.6px}h3{font-size:18px;line-height:1.4;margin:0 0 12px}p{margin:8px 0 16px}.muted{color:var(--muted);font-size:14px}
.masthead{position:relative;isolation:isolate;overflow:hidden;background:linear-gradient(118deg,#171717 5%,#314966 44%,#7895c2 58%,#1c2b40 78%,#171717 100%);padding:24px 32px;border-bottom:1px solid #c4d2e7}.masthead::before{content:"";position:absolute;inset:-80% -10%;z-index:-1;pointer-events:none;transform:rotate(-12deg);background:linear-gradient(180deg,transparent 35%,#b9d5ff50 47%,#eaf0fa90 49%,#8baddc30 51%,transparent 61%)}.masthead .wrap{position:relative;isolation:isolate;overflow:hidden;max-width:1040px;display:flex;gap:32px;align-items:end;justify-content:space-between;padding:40px;background:linear-gradient(125deg,#f4f8ffdd 0%,#c9dcf5bf 45%,#b0caebbf 100%);-webkit-backdrop-filter:blur(20px) saturate(150%);backdrop-filter:blur(20px) saturate(150%);border:1px solid #ffffffa6;border-radius:28px;box-shadow:0 16px 40px #07132440,inset 0 2px 2px #ffffffed,inset 2px 0 4px #ffffff8c,inset -2px 0 4px #bdd7ff73,inset 0 -2px 3px #ffffff80}.masthead .wrap::before{content:"";position:absolute;pointer-events:none;z-index:-1;inset:-125% -15% 36%;border-radius:50%;transform:rotate(-9deg);background:linear-gradient(180deg,#ffffff00 30%,#ffffff14 72%,#ffffff80 100%);border-bottom:1px solid #ffffffa6;box-shadow:0 4px 12px #ffffff24}.masthead .wrap::after{content:"";position:absolute;pointer-events:none;inset:3px;border-radius:24px;border:1px solid #ffffff38;box-shadow:inset 0 0 20px #eaf0fa26}.masthead h1{color:#172b49}.masthead p{color:#273e60;margin:0;font-size:18px;max-width:520px}.masthead .private-note{flex:0 0 200px;font-size:13px;font-weight:550;line-height:1.7;padding-bottom:4px;color:#172b49}
.report-tabs{display:flex;gap:12px;margin:0 auto 32px;max-width:1040px;padding-bottom:0}.report-tabs button{position:relative;isolation:isolate;overflow:hidden;border:1px solid var(--glass-rim);border-radius:16px;background:var(--glass-surface);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);padding:12px 24px;font-size:16px;font-weight:650;min-width:132px;color:#364c6c;box-shadow:var(--glass-shadow)}.report-tabs button::before{content:"";position:absolute;z-index:-1;pointer-events:none;inset:-120% -10% 48%;border-radius:50%;background:#ffffff1f;border-bottom:1px solid #ffffff40;transform:rotate(-8deg)}.report-tabs button:hover{border-color:#95afd1}.report-tabs button[aria-selected=true]{background:linear-gradient(125deg,#3d66a0,#244d85);color:#fff;border-color:#7397c8;box-shadow:0 6px 16px #315b9833,inset 0 2px 1px #ffffff70,inset 0 -1px 1px #152f5a70}
[role=tabpanel]{scroll-margin-top:24px}#summary-panel{max-width:1040px;margin:auto}.simple-section{--section-accent:var(--blue);--section-tint:var(--blue-soft);position:relative;isolation:isolate;background:var(--glass-surface);-webkit-backdrop-filter:blur(16px) saturate(120%);backdrop-filter:blur(16px) saturate(120%);border:1px solid var(--glass-rim);border-radius:24px;padding:32px;margin:0 0 32px;box-shadow:var(--glass-shadow);overflow:hidden}.simple-section::after{content:"";position:absolute;pointer-events:none;inset:2px;border-radius:21px;border:1px solid #ffffff70}.simple-section h2{position:relative;isolation:isolate;overflow:hidden;font-size:28px;line-height:1.2;margin:-32px -32px 24px;padding:24px 32px;background:linear-gradient(125deg,#ffffffa6,#ffffff14),var(--section-tint);color:var(--section-accent);border-bottom:1px solid #ffffffb3;box-shadow:inset 0 2px 2px #fff,inset 0 -1px 0 #ffffff66}.simple-section h2::before{content:"";position:absolute;z-index:-1;pointer-events:none;inset:-280% -5% 20%;border-radius:50%;transform:rotate(-7deg);background:linear-gradient(180deg,#ffffff00 55%,#ffffff70);border-bottom:1px solid #ffffffa6}.simple-section h3{font-size:17px;margin:0 0 8px}.simple-section>p{max-width:840px}.simple-section li p{margin:0;font-size:16px;color:#364154}.simple-section .more{color:var(--section-accent)}#summary-breaches{--section-accent:var(--coral);--section-tint:var(--coral-soft)}#summary-actions{--section-accent:var(--lilac);--section-tint:var(--lilac-soft)}#summary-search{--section-accent:var(--amber);--section-tint:var(--amber-soft)}
.simple-accounts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;padding:0;margin:24px 0;list-style:none}.simple-accounts li{min-width:0;padding:16px;background:linear-gradient(125deg,#ffffffde,#dfebfbd9);border:1px solid #ffffffed;border-radius:16px;box-shadow:0 4px 12px #315b9810,inset 0 2px 1px #fff,inset 0 -1px 2px #bbcee680;overflow-wrap:anywhere;transition:background .15s,border-color .15s}.simple-accounts li:hover{background:linear-gradient(125deg,#ffffffed,#cfdef5e6);border-color:#93afd6}.simple-accounts a{font-weight:650;text-decoration:none}.simple-accounts a:hover{text-decoration:underline}.simple-accounts li::marker{color:#59739a;font-weight:600}
.simple-breaches{list-style:none;padding:0;margin:28px 0;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px 32px}.simple-breaches li{border-left:3px solid #e8a48e;padding-left:16px;overflow-wrap:anywhere}.simple-breaches h3{color:#613c34}.simple-actions{padding-left:32px;margin:24px 0;display:grid;gap:24px}.simple-actions li{padding-left:12px}.simple-actions li::marker{color:var(--lilac);font-size:24px;font-weight:750}.simple-actions h3{color:#4e327c}.plain-note{padding:16px 20px;background:linear-gradient(125deg,#fffaf7,#fff0e9);border-left:3px solid #d58266;border-radius:0 12px 12px 0;box-shadow:inset 0 1px 0 #fff}.more{display:block;width:fit-content;font-size:15px;font-weight:600;margin-top:20px;text-decoration-thickness:1px}.simple-searches{list-style:none;padding:0;margin:24px 0;display:grid;gap:8px}.simple-searches>li{padding:16px 20px;background:linear-gradient(125deg,#fffdf6f5,#fff0cfcf);border:1px solid #ffffffed;border-radius:12px;box-shadow:inset 0 2px 1px #fff,inset 0 -1px 2px #ead7b580;color:#624514}.simple-searches span{color:#72511c;flex-shrink:0}.simple-hits{padding-left:24px}.simple-hits li{margin:16px 0}.summary-note{font-size:14px;color:var(--muted);margin:24px 4px}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:0 0 32px}.metric{background:var(--glass-surface);border:1px solid var(--glass-rim);border-top:4px solid var(--blue);border-radius:20px;padding:24px;box-shadow:var(--glass-shadow)}.metric:nth-child(2){border-top-color:var(--coral)}.metric:nth-child(3){border-top-color:var(--lilac)}.metric:nth-child(4){border-top-color:var(--amber)}.metric strong{font-size:40px;line-height:1.2;display:block;letter-spacing:-1px;margin-bottom:8px}.metric .label{display:block;font-weight:650;margin-bottom:4px}.metric p{font-size:14px;color:var(--muted);margin:0}.layout{display:grid;grid-template-columns:208px minmax(0,1fr);gap:32px}.sidebar{align-self:start;position:sticky;top:24px}.sidebar nav{display:grid;gap:4px;padding:8px;background:var(--glass-surface);border:1px solid var(--glass-rim);border-radius:16px;box-shadow:var(--glass-shadow)}.sidebar a{padding:8px 12px;text-decoration:none;border-radius:8px;font-size:15px}.sidebar a:hover{background:#dfe8f7}.downloads{border-top:1px solid var(--border);margin-top:24px;padding-top:16px;display:grid;gap:4px}.downloads p{font-size:14px;color:var(--muted);margin:0 12px 8px}.detail-content{min-width:0}.toolbar{display:flex;gap:12px;flex-wrap:wrap;align-items:end;margin-bottom:24px}.toolbar label{display:grid;gap:4px;font-size:14px}.toolbar select{font-size:16px}section{scroll-margin-top:24px;margin-bottom:40px}.section-intro{color:var(--muted)}.card-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.finding{background:var(--glass-surface);border:1px solid var(--glass-rim);border-radius:16px;box-shadow:var(--glass-shadow);padding:20px;overflow-wrap:anywhere;align-self:start}.finding summary{font-size:17px;line-height:1.4;font-weight:650}.finding[open] summary{margin-bottom:16px}.finding p:last-child{margin-bottom:0}.finding p{font-size:15px}.finding label{display:block;border-top:1px solid #dfe5ef;margin-top:16px;padding-top:16px;font-size:14px}.action-count{color:var(--muted);font-size:14px}.wide{grid-column:1/-1}.email-index{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px 24px;padding-left:24px;margin:24px 0}.email-card{scroll-margin-top:24px}
.service-totals{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin:24px 0}.service-totals>div{border-bottom:3px solid #a6bce0;padding:8px 4px}.service-totals strong{display:block;font-size:28px}.service-totals span{font-size:13px}.account-controls{display:flex;gap:12px;flex-wrap:wrap;align-items:end}.account-controls label{display:grid;gap:4px;font-size:14px}.account-controls label:first-child{flex:1;min-width:200px}.account-controls input{width:100%}#account-count{font-size:14px;color:var(--muted);margin:16px 0 8px}.table-scroll{overflow:auto;max-height:640px;border:1px solid var(--glass-rim);border-radius:16px;background:#fffffff5;box-shadow:var(--glass-shadow)}table{border-collapse:collapse;width:100%;font-size:14px}thead{position:sticky;top:0;z-index:1;background:linear-gradient(125deg,#f1f6ff,#dfeafa);box-shadow:inset 0 2px 1px #fff}th,td{text-align:left;padding:16px;vertical-align:top;border-bottom:1px solid #e0e6ef}thead th{font-weight:650;white-space:nowrap}tbody th{width:18%;overflow-wrap:anywhere}td:nth-child(2){width:22%}td:nth-child(3){width:20%}td:nth-child(4){min-width:240px}.service-detail summary{color:var(--blue);font-weight:600}.service-detail p{margin:12px 0;font-size:14px;overflow-wrap:anywhere}.state{display:inline-block;border-left:3px solid #a6bce0;padding-left:8px;font-weight:600}.state.unavailable{border-color:var(--amber)}.state.skipped,.state.not_applicable{border-color:#777}.state.candidate{border-color:var(--blue)}.risk-points{font-size:13px;color:var(--muted);margin-bottom:12px}.footer{max-width:1040px;margin:32px auto 0;border-top:1px solid var(--border);padding-top:24px;color:var(--muted);font-size:14px}noscript p{padding:16px;border:1px solid #a6bce0;background:#fff}

.shortcuts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:0 0 24px}
.shortcuts a{background:var(--glass-surface);border:1px solid var(--glass-rim);border-radius:16px;box-shadow:var(--glass-shadow);padding:16px;font-size:14px;text-decoration:none}
.shortcuts strong{display:block;color:#182a42;font-size:18px;line-height:1.3;margin-top:4px}
.shortcuts a:hover strong,.simple-breaches a:hover{text-decoration:underline}
.simple-searches>li>div{display:flex;justify-content:space-between;gap:8px}
.simple-searches a{font-weight:600}
.simple-breaches h3 a{color:inherit;text-decoration:none}
.simple-breaches .categories{margin-top:8px;font-size:14px;color:#594741}
.simple-section{scroll-margin-top:16px}
@media(max-width:760px){.shortcuts{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.shortcuts a{padding:12px}.shortcuts strong{font-size:16px}}
@media print{.shortcuts{display:none}}
@media(prefers-reduced-transparency:reduce){.shortcuts a{background:white}}
@media(max-width:1100px){.wrap{padding:24px}.masthead{padding:24px}.masthead .wrap{padding:32px}.masthead h1{font-size:44px}.layout{grid-template-columns:172px minmax(0,1fr);gap:24px}.card-grid{grid-template-columns:1fr}.metric{padding:20px}.metric strong{font-size:36px}.service-totals{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:760px){.wrap{padding:16px}.masthead{padding:16px}.masthead .wrap{display:block;padding:28px 24px}.masthead h1{font-size:38px;letter-spacing:-1.2px}.masthead p{font-size:16px}.masthead .private-note{max-width:none;margin-top:20px;font-size:12px}.report-tabs{margin-bottom:24px;padding-bottom:0}.report-tabs button{flex:1}.simple-section{padding:24px;margin-bottom:24px}.simple-section h2{font-size:24px;margin:-24px -24px 20px;padding:20px 24px}.simple-accounts{grid-template-columns:repeat(2,minmax(0,1fr))}.simple-breaches{grid-template-columns:1fr;gap:24px}.simple-searches>li{padding:16px}.simple-searches>li>div{flex-wrap:wrap}.simple-searches span{display:block;margin-top:4px}.layout{grid-template-columns:1fr}.sidebar{position:static}.sidebar nav,.downloads{display:flex;flex-wrap:wrap}.downloads p{width:100%}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.toolbar{gap:8px}.service-totals{grid-template-columns:repeat(2,minmax(0,1fr))}.table-scroll{max-height:520px}.email-index{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:440px){.simple-accounts{grid-template-columns:1fr}.simple-accounts li{padding:12px 16px}.simple-actions{padding-left:24px}.simple-actions li{padding-left:8px}.account-controls label{max-width:100%}.account-controls select{max-width:100%}}
@supports not ((backdrop-filter:blur(1px)) or (-webkit-backdrop-filter:blur(1px))){.masthead .wrap{background:#c7d8ee}.simple-section{background:#fff}}
@media(prefers-reduced-transparency:reduce){.simple-section,.finding,.metric,.sidebar nav,.table-scroll,.simple-accounts li,.simple-searches li{background:#fff}.simple-section,.report-tabs button{-webkit-backdrop-filter:none;backdrop-filter:none}.report-tabs button:not([aria-selected=true]){background:#fff}.simple-section::after,.simple-section h2::before,.report-tabs button::before{display:none}.masthead .wrap{background:#c7d8ee;-webkit-backdrop-filter:none;backdrop-filter:none}.masthead .wrap::before,.masthead .wrap::after{display:none}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
@media print{.simple-section::after,.simple-section h2::before,.report-tabs button::before{display:none}.simple-section{-webkit-backdrop-filter:none;backdrop-filter:none}.simple-section,.finding,.metric,.sidebar nav,.table-scroll,.simple-accounts li,.simple-searches li{background:#fff;box-shadow:none}.masthead::before,.masthead .wrap::before,.masthead .wrap::after{display:none}.masthead .wrap{-webkit-backdrop-filter:none;backdrop-filter:none}body{background:#fff;color:#000}.masthead{background:#fff;padding:0;border-bottom:1px solid #000}.masthead .wrap{background:#fff;color:#000;border:0;box-shadow:none;max-width:none;padding:16px 0}.masthead p,.masthead h1{color:#000}.wrap{max-width:none;padding:16px 0}.report-tabs,.sidebar,.toolbar,.account-controls,.downloads,.action-count,.more{display:none!important}.layout{display:block}.metrics{gap:8px}.metric{padding:12px;break-inside:avoid}.metric strong{font-size:28px}.card-grid{display:block}.finding{break-inside:avoid;margin:0 0 12px}.table-scroll{max-height:none;overflow:visible;border:0}thead{position:static;display:table-header-group}th,td{padding:8px}.service-row{break-inside:avoid}a{color:#000}section{margin-bottom:24px}.simple-section{padding:16px;border:0;box-shadow:none}.simple-section h2{margin:0 0 16px;padding:0;background:#fff;border:0;color:#000}.simple-breaches li,.simple-actions li{break-inside:avoid}}
'''

SCRIPT = '''
const panels=[...document.querySelectorAll('[role="tabpanel"]')];
const tabs=[...document.querySelectorAll('[role="tab"]')];
function activateTab(id){for(const panel of panels)panel.hidden=panel.id!==id;for(const tab of tabs){const active=tab.getAttribute('aria-controls')===id;tab.setAttribute('aria-selected',String(active));tab.tabIndex=active?0:-1;}}
for(const tab of tabs){tab.addEventListener('click',()=>{activateTab(tab.getAttribute('aria-controls'));location.hash=tab.getAttribute('aria-controls');});tab.addEventListener('keydown',event=>{let index=tabs.indexOf(tab);if(event.key==='ArrowRight')index=(index+1)%tabs.length;else if(event.key==='ArrowLeft')index=(index+tabs.length-1)%tabs.length;else if(event.key==='Home')index=0;else if(event.key==='End')index=tabs.length-1;else return;event.preventDefault();tabs[index].click();tabs[index].focus();});}
const sections=[...document.querySelectorAll('#details-panel section')];
const sectionFilter=document.querySelector('#section-filter');
function showSections(){for(const s of sections)s.hidden=sectionFilter.value!=='all'&&s.id!==sectionFilter.value;}
sectionFilter.addEventListener('change',showSections);
document.querySelector('nav').addEventListener('click',()=>{sectionFilter.value='all';showSections();});
function revealTarget(hash){const target=document.getElementById(hash.slice(1));if(!target)return;const panel=target.closest('[role="tabpanel"]');if(!panel)return;activateTab(panel.id);if(panel.id==='details-panel'){sectionFilter.value='all';showSections();}for(let parent=target;parent;parent=parent.parentElement){if(parent.tagName==='DETAILS')parent.open=true;}}
document.addEventListener('click',event=>{const anchor=event.target.closest('a[href^="#"]');if(anchor)revealTarget(anchor.getAttribute('href'));});
window.addEventListener('hashchange',()=>revealTarget(location.hash));
revealTarget(location.hash);
const details=[...document.querySelectorAll('details')];
document.querySelector('#expand').addEventListener('click',()=>details.forEach(d=>d.open=true));
document.querySelector('#collapse').addEventListener('click',()=>details.forEach(d=>d.open=false));
const rows=[...document.querySelectorAll('.service-row')];
const search=document.querySelector('#account-search'),statusFilter=document.querySelector('#account-status'),providerFilter=document.querySelector('#account-provider');
function filterAccounts(){const q=search.value.trim().toLowerCase();let n=0;for(const row of rows){row.hidden=!(row.dataset.search.includes(q)&&(statusFilter.value==='all'||row.dataset.status===statusFilter.value)&&(providerFilter.value==='all'||row.dataset.provider===providerFilter.value));if(!row.hidden)n++;}document.querySelector('#account-count').textContent='Showing '+n+' of '+rows.length+' service entries';document.querySelector('#account-empty').hidden=n!==0;}
search.addEventListener('input',filterAccounts);statusFilter.addEventListener('change',filterAccounts);providerFilter.addEventListener('change',filterAccounts);
document.querySelector('#account-reset').addEventListener('click',()=>{search.value='';statusFilter.value='all';providerFilter.value='all';filterAccounts();});
const actionChecks=[...document.querySelectorAll('.action-check')];
for(const input of actionChecks)input.addEventListener('change',()=>{document.querySelector('#action-count').textContent=actionChecks.filter(c=>c.checked).length+' of '+actionChecks.length+' actions noted in this view. Notes reset when reopened; they do not verify a fix or change the score.';});
let printState;
window.addEventListener('beforeprint',()=>{printState={hidden:[...panels,...sections,...rows].map(el=>[el,el.hidden]),open:details.map(el=>[el,el.open]),empty:document.querySelector('#account-empty').hidden};for(const el of [...panels,...sections,...rows])el.hidden=false;for(const el of details)el.open=true;document.querySelector('#account-empty').hidden=true;});
window.addEventListener('afterprint',()=>{if(!printState)return;for(const [el,hidden] of printState.hidden)el.hidden=hidden;for(const [el,open] of printState.open)el.open=open;document.querySelector('#account-empty').hidden=printState.empty;printState=null;});
document.querySelector('#print').addEventListener('click',()=>window.print());
'''


def render(data):
    sections=build(data); sites=account_rows(data); risks=risk_rows(data)
    incidents={b['url'] for c in data['checks'] if c['kind']=='email' and c['status']=='completed' for b in c['breaches']}
    email_checked=any(c['kind']=='email' and c['status']=='completed' for c in data['checks'])
    score=data['personal']['score']; known=sum(r['known'] for r in risks)
    email_sites=[s for s in sites if s['provider']=='user-scanner']
    email_candidates=[s for s in email_sites if s['status']=='candidate']
    email_browser=sum(s.get('method')=='visible-browser-result' for s in email_candidates)
    unresolved=sum(s['status']=='unavailable' for s in email_sites)
    metrics=[(str(score)+'/100' if score is not None else 'Unknown','Follow-up priority',f'{known} of 8 risk indicators known. Unknowns are not treated as safe.'),
             (str(len(incidents)) if email_checked else 'Unknown','Reported incidents','Listed by HIBP. Original leaked files were not inspected.' if email_checked else 'No completed HIBP result. This does not establish a clean history.'),
             (str(len(email_candidates)),'Possible email-linked accounts',str(len(email_candidates)-email_browser)+' User Scanner signals'+(' + '+str(email_browser)+' browser result.' if email_browser else '.')+' See the named email list.'),
             (str(len(email_sites)),'Email services in scope',f'{unresolved} unavailable. All outcomes and any separate username checks are included below.')]
    metric_html=''.join('<div class="metric"><strong>'+e(value)+'</strong><span class="label">'+e(label)+'</span><p>'+e(note)+'</p></div>' for value,label,note in metrics)
    rendered=[]
    for i,section in enumerate(sections):
        if i==3: content=service_table(data)
        else:
            cards=[]
            for j,row in enumerate(section['items']):
                body=''.join('<p>'+e(p)+'</p>' for p in row['paragraphs'])
                body+=''.join('<p>'+link(label,url)+'</p>' for label,url in row['links'])
                if i==1:body+='<label><input class="action-check" type="checkbox"> Action noted — recheck to verify the fix</label>'
                if i==6:body='<p class="risk-points">'+('Assessed' if risks[j]['known'] else 'Unknown')+' · '+str(risks[j]['points'])+' points added</p>'+body
                opened=' open' if i in (1,5,6,8) else ''
                anchor = f' id="search-{j}"' if i == 4 and row['kind'] == 'search' else ''
                cards.append('<details'+anchor+' class="finding'+(' wide' if i in (0,7) else '')+'" data-kind="'+e(row['kind'])+'"'+opened+'><summary>'+e(row['title'])+'</summary>'+body+'</details>')
            content='<div class="card-grid">'+''.join(cards)+'</div>'
        if i==1:content='<p class="action-count" id="action-count" role="status">0 of '+str(len(section['items']))+' actions noted in this view. Notes reset when reopened; they do not verify a fix or change the score.</p>'+content
        title='All account checks — every service and outcome' if i==3 else section['title']
        rendered.append('<section id="section-'+str(i)+'"><h2>'+e(title)+'</h2>'+content+'</section>')
    rendered.insert(1,rendered.pop())
    rendered.insert(1,'<section id="email-accounts"><h2>Accounts linked to your email — possible matches</h2>'+email_accounts(data)+'</section>')
    nav='<nav aria-label="Report sections">'+''.join('<a href="#'+anchor+'">'+e(label)+'</a>' for anchor,label in NAV)+'</nav>'
    downloads='<div class="downloads"><p>Optional downloads</p>'+download('Account checklist CSV','accounts.csv',account_csv(data),'text/csv')+download('Full report text','audit-report.txt',plain_text(sections),'text/plain')+download('Results JSON','findings.json',json.dumps(data,indent=2),'application/json')+'</div>'
    options='<option value="all">All dashboard sections</option>'+''.join('<option value="'+anchor+'">'+e(label)+'</option>' for anchor,label in NAV)
    page='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Digital Exposure Audit</title><style>'''+CSS+'''</style></head><body><header class="masthead"><div class="wrap"><div><h1>Your digital exposure check</h1><p>Accounts, data leaks, public information and next steps.</p></div><p class="private-note">Private report<br>Results from '''+e(display_time(data['created_at']))+'''</p></div></header><main class="wrap"><div class="report-tabs" role="tablist" aria-label="Report view"><button type="button" role="tab" id="summary-tab" aria-controls="summary-panel" aria-selected="true" tabindex="0">Summary</button><button type="button" role="tab" id="details-tab" aria-controls="details-panel" aria-selected="false" tabindex="-1">Details</button></div><noscript><style>#details-panel[hidden]{display:block!important}.report-tabs{display:none}</style><p>JavaScript is off. The summary and full details are both shown; filters need JavaScript.</p></noscript><div id="summary-panel" role="tabpanel" aria-labelledby="summary-tab">'''+simple_summary(data)+'''<p class="summary-note">Account matches can be wrong and some checks may not finish. Open Details for every result, skipped check and source.</p></div><div id="details-panel" role="tabpanel" aria-labelledby="details-tab" hidden><div class="metrics">'''+metric_html+'''</div><div class="layout"><aside class="sidebar">'''+nav+downloads+'''</aside><div class="detail-content"><div class="toolbar"><label>Show section<select id="section-filter">'''+options+'''</select></label><button type="button" id="expand">Expand all details</button><button type="button" id="collapse">Collapse all details</button><button type="button" id="print">Print full report</button></div>'''+''.join(rendered)+'''</div></div><p class="muted">The file opens without a server, login or external assets. Filters and action notes run locally. Opening a source link contacts that website. A scan is not anonymous: providers may receive the queried identifier and connection details.</p></div><footer class="footer"><p>Keep this report private. These are saved results; opening this file does not run a new scan.</p></footer></main><script>'''+SCRIPT+'''</script></body></html>'''
    return page,markdown([dict(title='Appropriate actions to take',items=sections[1]['items'])])

def main():
    import argparse
    from live_audit import private_write
    parser=argparse.ArgumentParser(description='Reformat an existing private findings.json as a complete HTML dashboard. No new scan is performed.')
    parser.add_argument('findings',type=Path);parser.add_argument('output',type=Path)
    args=parser.parse_args()
    try:
        if args.findings.stat().st_size>10_000_000:raise ValueError('Input too large')
        data=json.loads(args.findings.read_text())
        if data.get('schema_version')!=1:raise ValueError('Unsupported findings')
        page,_=render(data)
        args.output.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        private_write(args.output,page)
    except (OSError,ValueError,TypeError,KeyError):parser.exit(2,'Invalid findings or existing output. Use a new private HTML path.\n')
    print('Complete dashboard saved. Existing observation times retained; no scan performed.')

if __name__=='__main__':main()
