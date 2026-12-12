"""One plain-language report model shared by the dashboard, chat, text and PDF."""
import csv
from datetime import datetime
from html import escape
import io
import os
from urllib.parse import urlsplit
import report

# Short paraphrases of the linked public HIBP incident pages, checked 2026-12-12.
# This catalogue explains origins, not the contents of an individual's record.
INCIDENTS = {
 'SynthientCredentialStuffingThreatData': ('Lists of stolen email/password combinations', 'Synthient collected lists circulated by attackers in 2025, combining information from earlier breaches. Attackers use these lists to try reused passwords on other services.'),
 'Collection1': ('Collection of stolen login details - HIBP marks this incident unverified', 'A large collection of email/password pairs circulated on a hacking forum in 2019. This was an aggregate of older leaks, not an account called Collection #1.'),
 'ExploitIn': ('Collection of stolen login details - HIBP marks this incident unverified', 'A combined list of email/password pairs circulated in 2016 and was used to try reused passwords on other websites. Exploit.In is the list name, not proof you registered there.'),
 'LinkedInScrape': ('Public profile information copied into a dataset', 'In 2021, public LinkedIn profile information was copied, sold and circulated. HIBP describes public-data scraping, not access to private LinkedIn account data.'),
 'Twitter200M': ('Email addresses linked to public Twitter profiles', 'An interface was misused to associate emails with Twitter profiles in 2021. The resulting collection circulated on a hacking forum in 2023.'),
 'PDL': ('Exposed database on an unsecured server', 'Researchers found a large personal-information database on an unsecured Elasticsearch server in 2019. HIBP says the server was not owned by People Data Labs; a customer is believed to have exposed it.'),
 'Zynga': ('Data stolen from a game service', 'Zynga suffered a breach in 2019. Its incident includes email addresses and password hashes, which are encoded password representations that attackers may try to crack.'),
 'OnlinerSpambot': ('Files exposed on a spam operation server', 'Researchers found files containing email addresses and some associated passwords on a spam operation server in 2017. The public HIBP report does not establish a spreadsheet format.'),
 'LinkedIn': ('Data stolen from LinkedIn', 'LinkedIn was breached in 2012; email addresses and password hashes were offered for sale in 2016. HIBP describes weak password hashes, many of which were cracked.'),
}

RISK_LABELS = {
 'password': 'Has a password you still use appeared in the breached-password collection?',
 'email_breaches': 'Does your email appear in reported incidents?',
 'email_credentials_exposed': 'Do those incidents include passwords or login secrets?',
 'email_identity_or_financial_exposed': 'Do those incidents list bank, card or government-ID details?',
 'public_contact_exposed': 'Is your contact information publicly visible against your wishes?',
 'public_sensitive_exposed': 'Is sensitive personal information publicly visible against your wishes?',
 'mfa_enabled': 'Are your important accounts protected by a second sign-in step?',
 'passwords_unique': 'Does each important account have a different password?',
}
RISK_NEXT = {
 'password': 'Optional: run the local password check yourself in a trusted terminal. Never send a password to the assistant.',
 'email_breaches': 'Repeat the official HIBP email check if unavailable.',
 'email_credentials_exposed': 'Read the data categories on the linked incident reports.',
 'email_identity_or_financial_exposed': 'Read the data categories on the linked incident reports; these do not cover every possible leak.',
 'public_contact_exposed': 'Review public pages and decide whether the contact information was intended to be public.',
 'public_sensitive_exposed': 'Review public pages for sensitive information and confirm whether publication was intended.',
 'mfa_enabled': 'Check security settings on email, financial and other important accounts. MFA means an extra sign-in check, such as an authenticator app.',
 'passwords_unique': 'Review duplicates in your password manager privately; share only the yes/no result.',
}

STATUS = {'completed':'Completed', 'partial':'Partly completed', 'unavailable':'Could not complete', 'skipped':'Skipped',
          'not_applicable':'Not applicable to this username', 'candidate':'Possible account - confirm ownership', 'not_found':'No match returned'}

def display_time(value):
    try:
        return datetime.fromisoformat(value.replace('Z','+00:00')).astimezone().strftime('%d %b %Y, %I:%M %p %Z')
    except (ValueError, AttributeError):
        return str(value)

def item(title, *paragraphs, links=(), kind='general'):
    return dict(title=title, paragraphs=list(paragraphs), links=list(links), kind=kind)

def risk_rows(data):
    values=data['personal_inputs']; rows=[]
    observed=any(c['kind']=='email' and c['status']=='completed' for c in data['checks'])
    for key,expected,points,_,_ in report.RULES:
        value=values[key]; known=value is not None and value!='unchecked'
        applies=known and (value>0 if expected=='positive' else value==expected)
        source='HIBP visible incident categories' if key.startswith('email_') and observed else 'Owner-supplied assessment'
        if not known:
            result='Unknown - no completed assessment'; source='No evidence supplied for this indicator'
        elif key=='email_breaches': result=f'{value} distinct reported incidents in the checked results'
        elif key.startswith('email_'): result='Yes, listed in checked incidents' if value else 'Not listed in checked incidents; coverage is limited'
        elif key=='password': result='Found in the checked collection' if value=='found' else 'Not found in the checked collection'
        elif key.startswith('public_'): result='Unintended exposure reported' if value else 'No unintended exposure reported by owner'
        else: result='Yes, owner reported' if value else 'No, owner reported'
        rows.append(dict(key=key,title=RISK_LABELS[key],known=known,result=result,source=source,points=points if applies else 0,
                         next=RISK_NEXT[key],maximum=points))
    return rows

def account_rows(data):
    return [dict(s, provider=c['provider'], check_id=c['check_id'], observed_at=s.get('observed_at',c['observed_at']))
            for c in data['checks'] if c['kind'] in ('username','account') for s in c.get('sites',[])]

def actions(data):
    values=data['personal_inputs']; out=[]
    if values['password']=='found' or values['email_credentials_exposed'] is True or values['passwords_unique'] is False:
        out.append(item('First: replace any affected password you still use',
          'Use the genuine website or app. Change an affected password wherever you reused it, starting with your email account. Use a different generated password for each account.',
          'Then review signed-in devices and recovery details; sign out sessions you do not recognise. Enable a passkey or a second sign-in step where supported.',
          'Done when: affected or repeated passwords are replaced and account security settings have been checked. Old breach-history entries may remain after you fix the account.',
          links=[('HIBP password guidance','https://haveibeenpwned.com/Passwords')]))
    if values['email_identity_or_financial_exposed'] is True:
        out.append(item('Promptly: contact the institution for any listed financial or ID data',
          'Use its official app or published contact details to ask about fraud protection and replacement steps. Keep a private record of the incident and follow-up.',
          'This step applies because financial or government-ID categories were reported; it is not triggered by an email address alone.'))
    if values['email_breaches']:
        out.append(item('Next: watch for convincing scam messages',
          'Someone may combine your name, work details and old account information to make a message look real. Open the service directly instead of following unexpected sign-in or payment links.',
          'Do not pay a website to remove you from a historical breach list. Securing your accounts prevents reuse of old credentials; it does not erase copies already circulated.'))
    if any(s['status']=='candidate' for s in account_rows(data)):
        out.append(item('Next: confirm the possible accounts in the list',
          'Open the official service and sign in normally if you recognise it. Mark it as yours only after checking. A username match may belong to someone else; an email signal can be stale or wrong.',
          'For accounts you own, review privacy settings and close unused accounts after saving anything you need. Do not try to access an unfamiliar account.',
          'Done when: each candidate is marked confirmed, not yours, or still uncertain in your private account list.'))
    if values['public_contact_exposed'] is True or values['public_sensitive_exposed'] is True or any(c.get('results') for c in data['checks']):
        out.append(item('If a public page exposes information you want private',
          'Confirm the page contains your information. Ask the website owner to correct or remove it, then use eligible search-removal options. Removing a search result does not remove the original page.',
          'Done when: the source has changed and a later search no longer shows the unwanted information.',
          links=[('Google personal information removal options','https://support.google.com/websearch/answer/9673730')]))
    if values['mfa_enabled'] is None or values['passwords_unique'] is None:
        out.append(item('Fill the important gaps: sign-in protection and password reuse',
          'Check your email and other important accounts for a passkey or two-factor authentication. Review password reuse privately in your password manager. These settings cannot be established from a public scan.',
          'Share only the resulting yes/no assessment if you want the risk score updated.'))
    if any(c['status']!='completed' for c in data['checks']):
        out.append(item('Later: revisit checks that could not finish',
          'Use the named check list below to see which provider was blocked or unavailable. Recheck through the official website when it is available; do not bypass a challenge.',
          'An unavailable check is not a finding and is not evidence that you have no account or exposure.'))
    for f in data['backend']['findings']:
        out.append(item('Owned-system review: '+f['title'],f['action']))
    return out or [item('Keep the unknowns in view','Review the named unknown indicators below. No identified issue in this limited audit is not a complete security assessment.')]

def password_guidance(data):
    """Incident categories never establish which current password is exposed."""
    status=data['personal_inputs']['password']
    current={'unchecked':'Your current passwords have not been checked. An email breach listing does not establish that a password you still use is exposed.',
             'found':'You reported that a locally checked password was found in the breached-password collection. Replace it everywhere you still use it; the lookup does not identify which email or service used it.',
             'not_found':'You reported that a checked password was not found in the collection. This does not prove it is strong, unique or safe.'}[status]
    items=[item('What we know about passwords',current,
        'The email lookup does not reveal your actual old password, its length or its characters. Password data categories describe the incident; not every listed person necessarily had the same information exposed.')]
    incidents={b['url']:b for c in data['checks'] if c['kind']=='email' and c['status']=='completed' for b in c['breaches']
               if {v.casefold() for v in b['data_classes']} & {'passwords','password hints','security questions and answers'}}
    # Formats checked against the linked public HIBP incident pages on 2026-12-13.
    formats={'LinkedIn':('Password hashes (unsalted SHA-1). HIBP reports that many were cracked. A hash is a password fingerprint; attackers can try guesses against it.',
                        'If you still use the password you had on LinkedIn at the time of the 2012 breach, replace it on LinkedIn and everywhere else you reused it. If it was already replaced with a unique password, this historic listing alone does not show that the replacement leaked.'),
             'Zynga':('Password hashes (salted SHA-1). These are password fingerprints with an added value; their presence is not proof that your particular password was recovered.',
                      'If you still use the password from the affected Zynga account in 2019, change it there and on any other account using the same password. Use the official game or account settings.')}
    collections={'Collection1','ExploitIn','OnlinerSpambot','SynthientCredentialStuffingThreatData'}
    for b in incidents.values():
        slug=urlsplit(b['url']).path.rsplit('/',1)[-1]
        form,action=formats.get(slug,('Passwords or related login information were reported. The exact storage format was not established by this audit.',
            'Review the linked incident and replace any affected password you still use, including on other accounts where you reused it.'))
        if slug in collections:
            form='A collection containing email/password pairs, rather than a single service account. The exact format of your individual record is not available from this lookup.'
            action='There is no account named after this collection to reset. Review reused or exposed passwords privately in your password manager, prioritising your email account. Replace any affected password still in use wherever it was reused.'
        items.append(item(b['title'],'What the source reports: '+form,'What to change: '+action,
            'This does not reveal your password or establish that your current password is exposed.',links=[('Read the password-related incident report',b['url'])]))
    if not incidents:
        items.append(item('No password-related incident detail available','The completed email results contain no reported password category, or no email result was available. A password check remains a separate assessment.'))
    items.append(item('Optional: check a password you still use privately',
        'In your own trusted terminal, from the installed skill folder, run: python3 scripts/password_check.py (Windows: py -3 scripts/password_check.py). Enter the password only into its hidden prompt. Do not paste it into this chat or the HTML dashboard.',
        'The helper computes a fingerprint locally, sends only its first five characters to Pwned Passwords, and compares the response locally. It does not send the actual password, full fingerprint or email; the provider can still see connection metadata.',
        'If the result is found, replace that password everywhere it is still used. If it is not_found, keep checking uniqueness and account protection. Share only found, not_found or unchecked if you want the report updated.',
        links=[('How the private password lookup works','https://haveibeenpwned.com/Passwords')]))
    return items

def build(data):
    checks=data['checks']; p=data['personal']; counts={s:sum(c['status']==s for c in checks) for s in ('completed','partial','unavailable','skipped')}
    risk=risk_rows(data); sites=account_rows(data)
    incidents={b['url']:b for c in checks if c['kind']=='email' and c['status']=='completed' for b in c['breaches']}
    searches=[c for c in checks if c['kind']=='search']
    score='Not assessed' if p['score'] is None else f"{p['score']}/100 ({p['band']})"
    sections=[dict(title='Your results at a glance',items=[item('Private Digital Exposure Audit - beta',
       'Report generated: '+display_time(data['created_at'])+'. Observation times are shown beside each check.',
       f"Priority score: {score}. This is a follow-up priority score, not a percentage chance of being hacked.",
       f"Live checks: {len(checks)} planned; {counts['completed']} completed; {counts['partial']} partly completed; {counts['unavailable']} could not complete; {counts['skipped']} skipped. Each is named below.",
       f"Risk indicators: {sum(r['known'] for r in risk)} of 8 known. All eight, including the unknowns, are explained below.",
       f"Checked HIBP results list {len(incidents)} distinct incidents. Account tools returned {sum(s['status']=='candidate' for s in sites)} possible account signals; none is automatically confirmed as yours.",
       'Beta means this workflow is still being tested. Provider blocks and false signals are possible. This report distinguishes observed provider responses from confirmed ownership and from things that were not checked.')])]
    sections.append(dict(title='Appropriate actions to take',items=actions(data)))
    findings=[]
    for b in incidents.values():
        slug=urlsplit(b['url']).path.rsplit('/',1)[-1]
        origin,explanation=INCIDENTS.get(slug,('Incident reported by HIBP; original format not established',
            'Read the linked public incident report for the origin. This audit has not established whether the original data was a database, file collection or spreadsheet.'))
        findings.append(item(b['title'], 'What this is: '+origin+'.', explanation,
           'Where this audit found it: the official Have I Been Pwned email result and linked incident report.',
           'Reported information types: '+', '.join(b['data_classes'])+'.',
           'What is verified: HIBP returned this incident for the checked email. The audit did not retrieve leaked records, inspect a spreadsheet or establish that your current password is exposed. The information types describe the incident, not necessarily every person in it.',
           links=[('Read the public incident report',b['url'])],kind='email'))
    if not findings:
        completed=any(c['kind']=='email' and c['status']=='completed' for c in checks)
        findings=[item('No incident listings in the completed checks' if completed else 'Email breach history could not be assessed',
            'This does not rule out sensitive, private, unknown or unindexed breaches.')]
    sections.append(dict(title='What was found and where it came from',items=findings))
    account_items=[]
    for s in sites:
        if s['status']!='candidate': continue
        source='User Scanner email registration check' if s['provider']=='user-scanner' else 'Sherlock public username check'
        if s.get('method')=='visible-browser-result': source='Official browser observation after '+s['provider']
        account_items.append(item(s['site']+' - '+STATUS[s['status']],
           'Source: '+source+'. '+s['reason'], ('Browser evidence recorded: ' if s.get('method')=='visible-browser-result' else 'Observed: ')+display_time(s['observed_at'])+'. Check reference: '+s['check_id']+'.',
           ('Earlier tool attempt: '+s['previous_reason']) if s.get('previous_reason') else 'Ownership: not confirmed. This result adds no risk points.',
           links=[('Open the official service or public profile',s['url'])] if s['url'] else [],kind='account'))
    account_items.insert(0,item('Read the account signals with care', 'Only possible accounts are listed here. User Scanner registration responses and Sherlock username matches can be false positives; none proves ownership.', 'Every checked, skipped, invalid and unavailable service is listed with its reason in accounts.csv and account-checks.txt. Those files are part of this private report.'))
    sections.append(dict(title='Account list - possible, not confirmed',items=account_items or [item('No account outcomes available','The planned checks below explain which account tools were unavailable or not requested.')]))
    search_items=[]
    for c in searches:
        paragraphs=['Exact query: '+c.get('query','Not retained in this older report'),
           'Search provider: assistant host web search. This was not a direct Google search unless separately recorded.',
           'Result: '+STATUS[c['status']]+'. '+(f"{len(c.get('results',[]))} results returned." if c['status']=='completed' else c.get('reason','No observation')),
           'Observed: '+display_time(c['observed_at'])+'.',
           'Pages read: '+str(sum(h['verification']=='source_verified' for h in c.get('results',[])))+' source pages verified. Snippets alone are not a read or verified document.']
        links=[]
        for h in c.get('results',[]):
            paragraphs.append(h['title']+' - '+('Relevant identifier verified on the source page.' if h['verification']=='source_verified' else 'Search listing only; source page not verified.'))
            links.append(('Search result: '+h['title'],h['url']))
        paragraphs.append('A filetype query does not prove a spreadsheet or PDF exists. Zero returned results is limited search coverage, not proof of absence.')
        search_items.append(item(c['name'],*paragraphs,links=links,kind='search'))
    sections.append(dict(title='Public searches - exact queries, results and pages read',items=search_items or [item('No public searches planned','No email, username or domain was supplied for this module.')]))
    coverage=[]
    for c in checks:
        detail=c.get('reason') or 'A live result was recorded.'
        if c['kind']=='email' and c['status']=='completed': detail=f"{c['count']} incident listings returned by HIBP."
        if c['kind']=='search' and c['status']=='completed': detail=f"{len(c['results'])} search results returned."
        paragraphs=['Planned: '+c['purpose'], 'Outcome: '+STATUS[c['status']]+'. '+detail,
           'Provider: '+c['provider']+'. Observed: '+display_time(c['observed_at'])+'. Reference: '+c['check_id']+'.']
        if c.get('sites'):
            counts=site_counts(c['sites'])
            paragraphs.append('Service outcomes: '+counts+'. Full names and reasons: accounts.csv and account-checks.txt.')
        if c['status']!='completed': paragraphs.append('Next: use the full account checklist to review unavailable services individually. Do not repeatedly retry blocks. Skipped notification checks and invalid username formats are explained separately.')
        coverage.append(item(c['name'],*paragraphs))
    sections.append(dict(title='What was planned, completed or unavailable',items=coverage or [item('No live checks planned','This scope contains no identifiers for live checks.')]))
    sections.append(dict(title='All eight risk indicators',items=[item(r['title'],
       'Result: '+r['result']+'.', 'Source: '+r['source']+'.',
       f"Points added: {r['points']}"+ (f". If this issue is established, the rule adds {r['maximum']} points." if not r['known'] else '.'),
       'Next step: '+r['next']) for r in risk]))
    optional=[item('Not included in the live-check count',*data.get('not_planned',[]))]
    inventory=data.get('inventory')
    if inventory: optional.append(item('Owner-confirmed account inventory',f"{inventory['confirmed_accounts']} confirmed accounts; {inventory['unused_accounts']} unused. Supplied by the owner; scanner candidates do not change this count."))
    backend=data['backend']
    optional.append(item('Owned-system security review', 'No applicable backend checks in this scope.' if not backend['applicable'] else
        f"Owner-reported backend score: {backend['score']}; {backend['completed']} of {backend['applicable']} applicable checks known. No active security scan was performed."))
    optional.append(item('Limits and beta testing',data['email_result_limit'],
       'The full terminal workflow and a clean skill-folder installation were exercised on macOS in Codex. Actual Claude Code execution, Windows installation and physical iPhone viewing remain untested. PDF and text need no local dashboard server.',
       'Unknown indicators add no points; they are not treated as safe. Scores are capped at 100. Candidates and ordinary search visibility add no points.',
       'Private scope, results and account lists must stay out of public bug reports and GitHub commits.'))
    if data.get('validation_gaps'): optional.append(item('Observations rejected',f"{len(data['validation_gaps'])} invalid, duplicate or stale observations were ignored. Corresponding missing checks remain unavailable."))
    sections.append(dict(title='Not included, limits and testing status',items=optional))
    sections.append(dict(title='Passwords — what was reported and what to change',items=password_guidance(data)))
    return sections

def md_escape(value):
    text=str(value).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
    for char in ('\\','`','*','_','[',']','#','|'):
        text=text.replace(char,'\\'+char)
    return text.replace('\n',' ')

def summary(data):
    """Short reading copy; the full report keeps the detailed source explanations."""
    complete=sum(c['status']=='completed' for c in data['checks'])
    partial=sum(c['status']=='partial' for c in data['checks'])
    unavailable=sum(c['status']=='unavailable' for c in data['checks'])
    skipped=sum(c['status']=='skipped' for c in data['checks'])
    risks=risk_rows(data); p=data['personal']
    score='Not assessed' if p['score'] is None else f"{p['score']}/100 ({p['band']})"
    incident_count=len({b['url'] for c in data['checks'] if c['kind']=='email' and c['status']=='completed' for b in c['breaches']})
    sections=[dict(title='Start here',items=[item('Private audit summary - beta',
        'Generated: '+display_time(data['created_at'])+'.',
        f"Priority score: {score}; {sum(r['known'] for r in risks)} of 8 risk indicators known. This score is not a probability of being hacked.",
        f"{len(data['checks'])} planned checks: {complete} completed, {partial} partly completed, {unavailable} unavailable, {skipped} skipped.",
        f"HIBP returned {incident_count} distinct incident listings. These are provider reports, not leaked files inspected by this audit. Current password exposure is not established by an incident listing.",
        'The full audit-report has incident-by-incident origins, source links, observation times and limitations. This summary contains the same outcomes in a shorter format.')])]
    sections.append(dict(title='Appropriate actions',items=[item(a['title'],a['paragraphs'][0]) for a in actions(data)]))
    sections.append(dict(title='Every planned check',items=[item(c['name']+' - '+STATUS[c['status']],
        'Reference: '+c['check_id']+'. '+('Exact query: '+c['query']+'. ' if 'query' in c else '')+
        (str(len(c['results']))+' results returned; '+str(sum(h['verification']=='source_verified' for h in c['results']))+' source pages verified. Host search, not a direct Google search.' if 'results' in c else
         str(c['count'])+' incident listings returned by HIBP.' if 'count' in c else c.get('reason','No observation.'))+
        (' Service outcomes: '+site_counts(c['sites'])+'. Names and reasons: account-checks.txt.' if c.get('sites') else ''))
        for c in data['checks']]))
    sections.append(dict(title='Account checklist',items=[item('Signals from each attempted service',
        *[s['site']+' ('+s['provider']+'): '+STATUS[s['status']]+'.' for s in account_rows(data) if s['status']=='candidate' and (s['provider']=='user-scanner' or s.get('method')=='visible-browser-result')],
        'Sherlock public username signals: '+str(sum(s['status']=='candidate' for s in account_rows(data) if s['provider']=='sherlock'))+'. See the full account checklist for every site.',
        'No scanner match is automatically confirmed as yours. accounts.csv and account-checks.txt list ALL sites, reasons, sources and skipped checks.')]))
    sections.append(dict(title='All eight risk indicators',items=[item(r['title'],
        r['result']+f". Points added: {r['points']}. Source: "+r['source']+'.') for r in risks]))
    sections.append(dict(title='Limits and gaps',items=[item('What remains unassessed',*data.get('not_planned',[]),
        'No returned search results does not prove absence. Missing indicators remain unknown. The full report gives the next step for each gap.',
        'Full terminal scans and a clean skill-folder installation were tested on macOS. Actual Claude Code execution, Windows/Linux installation and iPhone viewing remain unverified.')]))
    return sections

def markdown(sections):
    lines=['# Digital Exposure Audit','']
    for section in sections:
        lines += ['## '+md_escape(section['title']),'']
        for row in section['items']:
            lines += ['### '+md_escape(row['title']),'']
            for p in row['paragraphs']: lines += [md_escape(p),'']
            for label,url in row['links']:
                lines += ['['+md_escape(label)+'](<'+url.replace('>','%3E').replace('<','%3C')+'>)','']
    return '\n'.join(lines)

def plain_text(sections):
    lines=['DIGITAL EXPOSURE AUDIT','PRIVATE REPORT','']
    for section in sections:
        lines += [section['title'].upper(),'']
        for row in section['items']:
            lines += [row['title'],*row['paragraphs']]
            lines += [label+': '+url for label,url in row['links']]
            lines.append('')
    return '\n'.join(lines)

def site_counts(sites):
    return '; '.join(str(sum(s['status']==state for s in sites))+' '+label for state,label in
        [('candidate','possible accounts'),('not_found','no signal'),('unavailable','unavailable'),('skipped','skipped to avoid notifications'),('not_applicable','invalid username for that site')])

def account_text(data):
    lines=['PRIVATE ACCOUNT CHECKLIST','Every service is listed. Candidates are not confirmed ownership.','']
    for c in data['checks']:
        if c['kind'] not in ('username','account'):continue
        lines += [c['name'],site_counts(c.get('sites',[])),'']
        for s in c.get('sites',[]):
            lines += [s['site']+' - '+STATUS[s['status']],s['reason'],
                'Source: '+s.get('method',c.get('method','Not observed'))+' | '+s.get('source_url',s['url']),
                ('Browser evidence recorded: ' if s.get('method')=='visible-browser-result' else 'Observed: ')+display_time(s.get('observed_at',c['observed_at']))]
            if s.get('previous_reason'):lines.append('Earlier tool result: '+s['previous_reason'])
            lines.append('')
    return '\n'.join(lines)

def account_csv(data):
    out=io.StringIO(); writer=csv.writer(out)
    writer.writerow(['Service','Detection source','Result','Ownership','Source URL','Observation or recording time','Notes','Earlier tool result'])
    def cell(s):
        s=str(s)
        return "'"+s if s.lstrip().startswith(('=','+','-','@')) else s
    for s in account_rows(data):
        writer.writerow(map(cell,[s['site'],s.get('method',s['provider']),STATUS[s['status']],'Not confirmed',s.get('source_url',s['url']),s['observed_at'],s['reason'],s.get('previous_reason','')]))
    return out.getvalue()

def write_pdf(path,sections):
    from reportlab.platypus import SimpleDocTemplate, Paragraph
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.colors import HexColor
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    import reportlab as rl
    from pathlib import Path
    # Bundled font avoids remote downloads and preserves searchable text.
    fonts=Path(rl.__file__).parent/'fonts'
    pdfmetrics.registerFont(TTFont('AuditVera',str(fonts/'Vera.ttf')))
    pdfmetrics.registerFont(TTFont('AuditVeraBold',str(fonts/'VeraBd.ttf')))
    body=ParagraphStyle('body',fontName='AuditVera',fontSize=11,leading=16,spaceAfter=9,splitLongWords=True)
    heading=ParagraphStyle('heading',parent=body,fontName='AuditVeraBold',fontSize=17,leading=22,spaceBefore=18,spaceAfter=12,keepWithNext=True)
    sub=ParagraphStyle('sub',parent=body,fontName='AuditVeraBold',fontSize=12,leading=17,spaceBefore=9,keepWithNext=True)
    flow=[Paragraph('Digital Exposure Audit',heading),Paragraph('Private report | Beta',body)]
    for section in sections:
        flow.append(Paragraph(escape(section['title']),heading))
        for row in section['items']:
            flow.append(Paragraph(escape(row['title']),sub))
            flow.extend(Paragraph(escape(p),body) for p in row['paragraphs'])
            for label,url in row['links']:
                flow.append(Paragraph('<link href="'+escape(url,quote=True)+'" color="#315583">'+escape(label)+'</link>',body))
    def footer(canvas,doc):
        canvas.setFont('AuditVera',8);canvas.setFillColor(HexColor('#555555'))
        canvas.drawString(24,16,'Private | Digital Exposure Audit')
        canvas.drawRightString(372,16,str(doc.page))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        SimpleDocTemplate(f,pagesize=(396,612),leftMargin=24,rightMargin=24,topMargin=24,bottomMargin=32,
            title='Private Digital Exposure Audit',author='Digital Exposure Audit').build(flow,onFirstPage=footer,onLaterPages=footer)
