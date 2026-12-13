"""Self-contained private dashboard with every recorded service outcome."""
import base64
from collections import Counter
from html import escape as e
import json
from pathlib import Path
from urllib.parse import urlsplit
from readable_report import build, markdown, plain_text, account_rows, account_csv, display_time, risk_rows

LABELS = ['Overview', 'Actions to take', 'Breach findings', 'All account checks',
          'Exact searches', 'Check coverage', 'Risk indicators', 'Limits and beta testing', 'Passwords and changes']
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
    'LinkedIn': 'LinkedIn account data was stolen in 2012. Email addresses and password records leaked; many of the passwords were later cracked.',
}


def simple_actions(data):
    values=data['personal_inputs']; out=[]
    if values['password']=='found' or values['email_credentials_exposed'] is True or values['passwords_unique'] is False:
        out.append(('Replace affected or reused passwords', 'If you still use a password from an affected account, change it everywhere you reused it. Start with your email account and use a different password for each service.'))
    if values['email_identity_or_financial_exposed'] is True:
        out.append(('Protect any listed bank or identity details', 'Contact the relevant bank or organisation through its official app or phone number. Ask what protection or replacement steps are needed.'))
    if values['mfa_enabled'] is not True:
        out.append(('Add an extra sign-in step', 'Check your email and other important accounts for a passkey or two-factor authentication, such as an authenticator app. This scan cannot check that setting for you.'))
    if any(s['status']=='candidate' for s in account_rows(data)):
        out.append(('Review the accounts you recognise', 'Open the official service and check that the account is yours. Secure accounts you use; save anything important before closing an unused account.'))
    if values['public_contact_exposed'] is True or values['public_sensitive_exposed'] is True:
        out.append(('Remove information you want kept private', 'Ask the website owner to remove or correct your information. Then check the search engine’s removal options for any remaining search listing.'))
    if values['email_breaches']:
        out.append(('Watch for convincing scam messages', 'Leaked names and account details can make fake messages look real. Open the official app or website yourself when an unexpected message asks you to sign in or pay.'))
    return out or [('Review the checks that are still unknown', 'Open Details to see what could not be checked. A scan with no reported issue is not a guarantee that every account is safe.')]


def simple_summary(data):
    """A short reading view, derived only from the existing observations."""
    checks=data['checks']; sites=account_rows(data)
    email_sites=[s for s in sites if s['provider']=='user-scanner']
    candidates=sorted([s for s in email_sites if s['status']=='candidate'],key=lambda s:s['site'].casefold())
    if candidates:
        account_intro=f'<p><strong>{len(candidates)} possible matches.</strong> Confirm which accounts are yours. A match does not mean the account was hacked.</p>'
    elif email_sites:
        account_intro='<p>No possible accounts were returned. Some services may not have been checked successfully; this does not mean you have no accounts.</p>'
    else:
        account_intro='<p>No email-account results are available for this report.</p>'
    names='<ol class="simple-accounts" type="A">'+''.join('<li>'+ (link(s['site'],s.get('url','')) or e(s['site']))+'</li>' for s in candidates)+'</ol>' if candidates else ''
    accounts='<section id="summary-accounts" class="simple-section"><h2>Accounts found via email</h2>'+account_intro+names+'<a class="more" href="#email-accounts">How these accounts were found →</a></section>'

    completed=[c for c in checks if c['kind']=='email' and c['status']=='completed']
    incidents={b['url']:b for c in completed for b in c['breaches']}
    if incidents:
        intro=f'<p>Have I Been Pwned, a service that tracks leaked data, lists your email in <strong>{len(incidents)} incidents</strong>. Here is what happened in each one.</p>'
    elif completed:
        intro='<p>No incidents were listed in the completed email checks. Some leaks are private, unknown or missing from the service.</p>'
    else:
        intro='<p>The email breach check could not be completed. Your breach history is unknown.</p>'
    password_note={'unchecked':'Your current passwords have not been checked.',
                   'found':'You reported that a password you checked privately was found in leaked-password data. Change it wherever you still use it.',
                   'not_found':'You reported that a privately checked password was not found in the collection. That does not prove it is safe.'}[data['personal_inputs']['password']]
    rows=[]
    for b in incidents.values():
        slug=urlsplit(b['url']).path.rsplit('/',1)[-1]
        explanation=SHORT_INCIDENTS.get(slug,'This incident was listed for your email. Reported information: '+', '.join(b['data_classes'])+'.')
        rows.append('<li><h3>'+e(b['title'])+'</h3><p>'+e(explanation)+'</p></li>')
    breaches='<section id="summary-breaches" class="simple-section"><h2>Breaches your email was found in</h2>'+intro+'<ul class="simple-breaches">'+''.join(rows)+'</ul><p class="plain-note">'+e(password_note)+' An email listing does not reveal your password.</p><a class="more" href="#section-2">Sources and full breach details →</a></section>'

    steps=''.join('<li><h3>'+e(title)+'</h3><p>'+e(body)+'</p></li>' for title,body in simple_actions(data))
    actions='<section id="summary-actions" class="simple-section"><h2>What to fix and how</h2><ol class="simple-actions">'+steps+'</ol><a class="more" href="#section-8">Password advice for each breach →</a><a class="more" href="#section-1">All recommendations and completion checklist →</a></section>'

    searches=[c for c in checks if c['kind']=='search']
    finished=[c for c in searches if c['status']=='completed']
    hits=[h for c in finished for h in c.get('results',[])]
    if hits:
        result=f'<p><strong>{len(hits)} search listings returned.</strong> Each listing below says whether its source page was checked.</p>'
    elif finished:
        result=f'<p><strong>No pages were returned</strong> by the {len(finished)} searches that completed. This does not prove your information is absent from the web.</p>'
    else:
        result='<p>No public searches were completed. Public search visibility is unknown.</p>'
    search_rows=[]
    for c in searches:
        outcome=(str(len(c.get('results',[])))+' results returned') if c['status']=='completed' else 'Could not complete' if c['status']!='skipped' else 'Not run'
        search_rows.append('<li><strong>'+e(c['name'])+'</strong><span>'+outcome+'</span></li>')
    hit_rows=''.join('<li>'+link(h['title'],h['url'])+'<p>'+('Your searched identifier was checked on the source page.' if h['verification']=='source_verified' else 'Search listing only. The source page was not verified.')+'</p></li>' for h in hits)
    provider='<p class="muted">Search provider: the assistant’s web search. Google was not checked separately.</p>' if searches else '<p>No public search queries were planned for this report.</p>'
    searches_html='<section id="summary-search" class="simple-section"><h2>Where you appeared in public searches</h2>'+result+('<ul class="simple-searches">'+''.join(search_rows)+'</ul>' if search_rows else '')+('<ul class="simple-hits">'+hit_rows+'</ul>' if hit_rows else '')+provider+'<a class="more" href="#section-4">Exact searches, search operators (“dorking”) and pages reviewed →</a><a class="more" href="#section-7">Other areas and checks outside this audit →</a></section>'
    return accounts+breaches+actions+searches_html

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
.email-index{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px 24px;padding-left:24px;margin:24px 0}.email-card{scroll-margin-top:24px}@media(max-width:760px){.email-index{grid-template-columns:repeat(2,minmax(0,1fr))}}
:root{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#171717;background:#f2f5fa;color-scheme:light;font-size:16px}*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;line-height:1.55}a{color:#284f89;text-underline-offset:3px;overflow-wrap:anywhere}button,input,select{font:inherit}button,select,input[type=search]{border:1px solid #9aaecb;border-radius:8px;padding:8px 12px;min-height:44px;background:white;color:#171717}button,select,summary{cursor:pointer}input[type=checkbox]{width:20px;height:20px;accent-color:#315583;vertical-align:middle;margin-right:8px}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,.table-scroll:focus-visible{outline:3px solid #557bb3;outline-offset:3px}.wrap{max-width:1440px;margin:auto;padding:32px}.masthead{background:#171717;color:#fff;border-bottom:4px solid #a6bce0}.masthead .wrap{display:flex;gap:32px;align-items:center;justify-content:space-between}h1{font-size:36px;letter-spacing:-1px;line-height:1.15;margin:0 0 12px}h2{font-size:26px;line-height:1.25;margin:0 0 16px;letter-spacing:-.5px}h3{font-size:18px;line-height:1.4;margin:0 0 12px}p{margin:8px 0 16px}.masthead p{color:#d1daea;margin:0}.masthead .private-note{max-width:280px;font-size:14px}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:0 0 24px}.metric{background:linear-gradient(135deg,#f9fbff,#eaf0fa);border:1px solid #a6bce0;border-radius:12px;padding:24px}.metric strong{font-size:40px;line-height:1.2;display:block;letter-spacing:-1px;margin-bottom:8px}.metric .label{display:block;font-weight:650;margin-bottom:4px}.metric p{font-size:14px;color:#475161;margin:0}.layout{display:grid;grid-template-columns:208px minmax(0,1fr);gap:32px}.sidebar{align-self:start;position:sticky;top:24px}.sidebar nav{display:grid;gap:4px}.sidebar a{padding:8px 12px;text-decoration:none;border-radius:8px;font-size:15px}.sidebar a:hover{background:#e0e8f5}.sidebar .downloads{border-top:1px solid #c7d3e4;margin-top:24px;padding-top:16px;display:grid;gap:4px}.sidebar .downloads p{font-size:14px;color:#475161;margin:0 12px 8px}.toolbar{display:flex;gap:12px;flex-wrap:wrap;align-items:end;margin-bottom:24px}.toolbar label{display:grid;gap:4px;font-size:14px}.toolbar select{font-size:16px}section{scroll-margin-top:24px;margin-bottom:40px}section>.section-intro{color:#475161}.card-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.finding{background:#fff;border:1px solid #c7d3e4;border-radius:12px;padding:20px;overflow-wrap:anywhere;align-self:start}.finding summary{font-size:17px;line-height:1.4;font-weight:650}.finding[open] summary{margin-bottom:16px}.finding p:last-child{margin-bottom:0}.finding p{font-size:15px}.finding label{display:block;border-top:1px solid #dfe5ef;margin-top:16px;padding-top:16px;font-size:14px}.action-count{color:#475161;font-size:14px}.wide{grid-column:1/-1}.muted{color:#475161;font-size:14px}.service-totals{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin:24px 0}.service-totals>div{border-bottom:3px solid #a6bce0;padding:8px 4px}.service-totals strong{display:block;font-size:28px}.service-totals span{font-size:13px}.account-controls{display:flex;gap:12px;flex-wrap:wrap;align-items:end}.account-controls label{display:grid;gap:4px;font-size:14px}.account-controls label:first-child{flex:1;min-width:200px}.account-controls input{width:100%}#account-count{font-size:14px;color:#475161;margin:16px 0 8px}.table-scroll{overflow:auto;max-height:640px;border:1px solid #c7d3e4;border-radius:12px;background:white}table{border-collapse:collapse;width:100%;font-size:14px}thead{position:sticky;top:0;z-index:1;background:#eaf0fa}th,td{text-align:left;padding:16px;vertical-align:top;border-bottom:1px solid #e0e6ef}thead th{font-weight:650;white-space:nowrap}tbody th{width:18%;overflow-wrap:anywhere}td:nth-child(2){width:22%}td:nth-child(3){width:20%}td:nth-child(4){min-width:240px}.service-detail summary{color:#284f89;font-weight:600}.service-detail p{margin:12px 0;font-size:14px;overflow-wrap:anywhere}.state{display:inline-block;border-left:3px solid #a6bce0;padding-left:8px;font-weight:600}.state.unavailable{border-color:#a06925}.state.skipped,.state.not_applicable{border-color:#8b8b8b}.state.candidate{border-color:#315583}.risk-points{font-size:13px;color:#475161;margin-bottom:12px}.footer{border-top:1px solid #c7d3e4;padding-top:24px;color:#475161;font-size:14px}noscript p{padding:16px;border:1px solid #a6bce0;background:white}
@media(max-width:1100px){.wrap{padding:24px}.layout{grid-template-columns:172px minmax(0,1fr);gap:24px}.card-grid{grid-template-columns:1fr}.metric{padding:20px}.metric strong{font-size:36px}.service-totals{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:760px){.layout{grid-template-columns:1fr}.sidebar{position:static}.sidebar nav,.sidebar .downloads{display:flex;flex-wrap:wrap}.masthead .wrap{display:block}.masthead .private-note{max-width:none;margin-top:16px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.wrap{padding:20px}.toolbar{gap:8px}h1{font-size:32px}.service-totals{grid-template-columns:repeat(2,minmax(0,1fr))}.table-scroll{max-height:520px}.sidebar .downloads p{width:100%}}
@media print{body{background:white}.masthead{background:white;color:black;border-bottom:1px solid black}.masthead p{color:black}.wrap{max-width:none;padding:16px 0}.sidebar,.toolbar,.account-controls,.downloads,.action-count{display:none!important}.layout{display:block}.metrics{gap:8px}.metric{padding:12px;break-inside:avoid}.metric strong{font-size:28px}.card-grid{display:block}.finding{break-inside:avoid;margin:0 0 12px}.table-scroll{max-height:none;overflow:visible;border:0}thead{position:static;display:table-header-group}th,td{padding:8px}.service-row{break-inside:avoid}a{color:black}section{margin-bottom:24px}}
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
function revealTarget(hash){const target=document.getElementById(hash.slice(1));if(!target)return;const panel=target.closest('[role="tabpanel"]');if(!panel)return;activateTab(panel.id);if(panel.id==='details-panel'){sectionFilter.value='all';showSections();}for(let parent=target.parentElement;parent;parent=parent.parentElement){if(parent.tagName==='DETAILS')parent.open=true;}}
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

CSS += '''
.masthead .wrap{padding-top:24px;padding-bottom:24px}.masthead h1{font-size:32px}.masthead .private-note{font-size:14px}
.report-tabs{display:flex;gap:24px;border-bottom:1px solid #c7d3e4;margin:0 auto 32px;max-width:1040px}.report-tabs button{border:0;border-radius:0;border-bottom:4px solid transparent;background:transparent;padding:12px 4px;font-size:18px;font-weight:600;min-width:100px}.report-tabs button[aria-selected=true]{border-bottom-color:#315583;color:#284f89}
[role=tabpanel]{scroll-margin-top:24px}#summary-panel{max-width:1040px;margin:auto}.simple-section{background:#fff;border:1px solid #d4deec;border-radius:12px;padding:32px;margin:0 0 24px}.simple-section h2{font-size:26px;margin-bottom:12px}.simple-section h3{font-size:17px;margin:0 0 4px}.simple-section>p{max-width:800px}.simple-section li p{margin:0;font-size:16px}.simple-accounts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px 32px;padding-left:28px;margin:24px 0}.simple-accounts li{padding:4px}.simple-accounts a{font-weight:600;text-decoration:none}.simple-accounts a:hover{text-decoration:underline}.simple-accounts li::marker{color:#657083}.simple-breaches{list-style:none;padding:0;margin:24px 0;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px 32px}.simple-breaches li{border-top:1px solid #e0e6ef;padding-top:16px;overflow-wrap:anywhere}.simple-actions{padding-left:24px;margin:24px 0;display:grid;gap:20px}.simple-actions li{padding-left:8px}.simple-actions li::marker{color:#315583;font-weight:700}.plain-note{padding:16px;background:#eaf0fa;border-radius:8px}.more{display:block;width:fit-content;font-size:15px;margin-top:16px}.simple-searches{list-style:none;padding:0;margin:24px 0}.simple-searches li{display:flex;justify-content:space-between;gap:16px;border-bottom:1px solid #e0e6ef;padding:12px 0}.simple-searches span{color:#475161;flex-shrink:0}.simple-hits{padding-left:24px}.simple-hits li{margin:16px 0}.summary-note{font-size:14px;color:#475161;margin:24px 4px}.footer{max-width:1040px;margin:32px auto 0}.detail-content{min-width:0}
@media(max-width:760px){.wrap{padding:16px}.simple-section{padding:24px}.simple-accounts{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 24px}.simple-breaches{grid-template-columns:1fr;gap:16px}.simple-searches li{display:block}.simple-searches span{display:block;margin-top:4px}.masthead h1{font-size:28px}.simple-section h2{font-size:24px}.report-tabs{margin-bottom:24px}.report-tabs button{flex:1}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media print{.report-tabs,.more{display:none!important}.simple-section{padding:16px;border:0}.simple-breaches li,.simple-actions li{break-inside:avoid}}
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
                cards.append('<details class="finding'+(' wide' if i in (0,7) else '')+'" data-kind="'+e(row['kind'])+'"'+opened+'><summary>'+e(row['title'])+'</summary>'+body+'</details>')
            content='<div class="card-grid">'+''.join(cards)+'</div>'
        if i==1:content='<p class="action-count" id="action-count" role="status">0 of '+str(len(section['items']))+' actions noted in this view. Notes reset when reopened; they do not verify a fix or change the score.</p>'+content
        title='All account checks — every service and outcome' if i==3 else section['title']
        rendered.append('<section id="section-'+str(i)+'"><h2>'+e(title)+'</h2>'+content+'</section>')
    rendered.insert(1,rendered.pop())
    rendered.insert(1,'<section id="email-accounts"><h2>Accounts linked to your email — possible matches</h2>'+email_accounts(data)+'</section>')
    nav='<nav aria-label="Report sections">'+''.join('<a href="#'+anchor+'">'+e(label)+'</a>' for anchor,label in NAV)+'</nav>'
    downloads='<div class="downloads"><p>Optional downloads</p>'+download('Account checklist CSV','accounts.csv',account_csv(data),'text/csv')+download('Full report text','audit-report.txt',plain_text(sections),'text/plain')+download('Results JSON','findings.json',json.dumps(data,indent=2),'application/json')+'</div>'
    options='<option value="all">All dashboard sections</option>'+''.join('<option value="'+anchor+'">'+e(label)+'</option>' for anchor,label in NAV)
    page='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Digital Exposure Audit</title><style>'''+CSS+'''</style></head><body><header class="masthead"><div class="wrap"><div><h1>Your digital exposure check</h1><p>Accounts, data leaks and what to do next.</p></div><p class="private-note">Private report · Beta<br>Results from '''+e(display_time(data['created_at']))+'''</p></div></header><main class="wrap"><div class="report-tabs" role="tablist" aria-label="Report view"><button type="button" role="tab" id="summary-tab" aria-controls="summary-panel" aria-selected="true" tabindex="0">Summary</button><button type="button" role="tab" id="details-tab" aria-controls="details-panel" aria-selected="false" tabindex="-1">Details</button></div><noscript><style>#details-panel[hidden]{display:block!important}.report-tabs{display:none}</style><p>JavaScript is off. The summary and full details are both shown; filters need JavaScript.</p></noscript><div id="summary-panel" role="tabpanel" aria-labelledby="summary-tab">'''+simple_summary(data)+'''<p class="summary-note">This tool is still being tested. Account matches can be wrong and some checks may not finish. Open Details for every result, skipped check and source.</p></div><div id="details-panel" role="tabpanel" aria-labelledby="details-tab" hidden><div class="metrics">'''+metric_html+'''</div><div class="layout"><aside class="sidebar">'''+nav+downloads+'''</aside><div class="detail-content"><div class="toolbar"><label>Show section<select id="section-filter">'''+options+'''</select></label><button type="button" id="expand">Expand all details</button><button type="button" id="collapse">Collapse all details</button><button type="button" id="print">Print full report</button></div>'''+''.join(rendered)+'''</div></div><p class="muted">The file opens without a server, login or external assets. Filters and action notes run locally. Opening a source link contacts that website. A scan is not anonymous: providers may receive the queried identifier and connection details.</p></div><footer class="footer"><p>Keep this report private. These are saved results; opening this file does not run a new scan.</p></footer></main><script>'''+SCRIPT+'''</script></body></html>'''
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
