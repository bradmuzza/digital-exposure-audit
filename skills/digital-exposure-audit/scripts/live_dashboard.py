"""Private offline HTML: no external assets, tracking, or network requests."""
from html import escape as e

def render(data):
    personal=data['personal']; score=personal['score']; checks=data['checks']
    complete=sum(c['status']=='completed' for c in checks)
    rows=[]; actions=[]
    for f in personal['findings']:
        actions.append((f['title'],f['action'],str(f['points'])+' points'))
    for f in data['backend']['findings']:
        actions.append((f['title'],f['action'],str(f['score'])+' backend risk'))
    for c in checks:
        label=c['provider']+' · '+c['check_id']
        if c['kind']=='email' and c['status']=='completed':
            for b in c['breaches']:
                credentials='Passwords' in b['data_classes']
                action='Replace any still-used or reused password associated with this incident. Enable MFA and review active sessions.' if credentials else 'Review exposed data categories and watch for convincing phishing messages.'
                rows.append(('email','provider-observed',b['title'],', '.join(b['data_classes']),b['url'],action,
                             'Credential exposure category' if credentials else 'Breach history',c['observed_at']))
        elif c['kind']=='username':
            for s in c.get('sites',[]):
                if s['status']=='candidate':
                    rows.append(('username','candidate',s['site']+' username match','Account ownership is unverified.',s['url'],
                      'Confirm ownership before acting. Review privacy settings and close unused accounts you own.','0 points',c['observed_at']))
        elif c['kind']=='search' and c['status']=='completed':
            for s in c['results']:
                rows.append(('search',s['verification'],s['title'],'Public search result; visibility alone is not a security issue.',s['url'],
                  'Confirm the page belongs to you and whether publication was intended before requesting removal.','0 points',c['observed_at']))
    seen=set(); cards=[]
    for category,verification,title,detail,url,action,risk,time in rows:
        if (category,url) in seen: continue
        seen.add((category,url))
        cards.append(f'<details class="finding" data-kind="{e(category)}"><summary><span>{e(title)}</span><small>{e(verification.replace("_"," "))}</small></summary><p>{e(detail)}</p><p>{e(risk)} · observed {e(time)}</p><p>{e(action)}</p><a href="{e(url,quote=True)}" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">View source ↗</a><label><input type="checkbox"> Action taken — retest required</label></details>')
    coverage=''.join(f'<tr><th scope="row">{e(c["provider"])}<small>{e(c["check_id"])}</small></th><td>{e(c["status"])}</td><td>{e(c.get("reason", ""))}'+
       (''.join(f'<p>{e(s["site"])}: {e(s["status"])} — {e(s["reason"])}</p>' for s in c.get('sites',[])))+
       (f'<p>{len(c["results"])} indexed results returned. This is limited search coverage.</p>' if 'results' in c else '')+'</td></tr>' for c in checks)
    next_steps=''.join(f'<li><strong>{e(title)} · {e(points)}</strong><p>{e(action)}</p></li>' for title,action,points in actions)
    unknown=', '.join(k.replace('_',' ') for k in personal['unknown'])
    inventory=data.get('inventory')
    inventory_text=f'{inventory["confirmed_accounts"]} confirmed accounts; {inventory["unused_accounts"]} unused. Owner-reported.' if inventory else 'Not assessed: no owner-reviewed inventory supplied.'
    backend=data['backend']
    backend_text='Not applicable to this personal-only scope.' if backend['applicable']==0 else f'Owner-reported score: {backend["score"]}; {backend["completed"]}/{backend["applicable"]} checks known.'
    page='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Digital Exposure Audit</title><style>
    :root{color-scheme:dark;font-family:system-ui,sans-serif;color:#edf1f8;background:#171717}*{box-sizing:border-box}body{max-width:1120px;margin:0 auto;padding:48px 24px;line-height:1.55}h1{font-size:clamp(32px,5vw,48px);margin:0 0 8px;letter-spacing:-1px}h2{font-size:24px;margin:0 0 16px}p{margin:8px 0 16px}a{color:#bbd1f2}header p,.muted,small{color:#bdc7d5}header{margin-bottom:32px}.overview{background:linear-gradient(135deg,#eaf0fa,#a6bce0);color:#171717;padding:32px;border-radius:16px;display:grid;grid-template-columns:1fr 2fr;gap:32px}.score{font-size:64px;font-weight:700;line-height:1.1}.score small{font-size:24px;color:#333}section{margin-top:32px}button,select{font:inherit;border:1px solid #7d8ba0;border-radius:8px;padding:8px 16px;background:#252d39;color:#fff;cursor:pointer}button:focus-visible,select:focus-visible,summary:focus-visible,a:focus-visible{outline:3px solid #a6bce0;outline-offset:4px}.controls{display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:16px}.finding{border-top:1px solid #4d5664;padding:16px 0}.finding[hidden]{display:none}summary{cursor:pointer;display:flex;justify-content:space-between;gap:16px;font-weight:600}summary small{font-weight:400}label{display:block;margin-top:16px}input{width:20px;height:20px;vertical-align:middle}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:16px 8px;vertical-align:top;border-bottom:1px solid #4d5664}th small{display:block;font-weight:400}.table-wrap{overflow-x:auto}ol{padding-left:24px}footer{border-top:1px solid #4d5664;padding-top:24px;margin-top:32px;font-size:14px}@media(max-width:640px){body{padding:24px 16px}.overview{grid-template-columns:1fr;gap:16px;padding:24px}summary{display:block}summary small{display:block}th,td{padding:12px 8px}}@media print{body{color:#111;background:white;padding:0}.controls{display:none}a,small,.muted{color:#333}.overview{background:#eee}details{break-inside:avoid}details[hidden]{display:block}details>*{display:block}}
    </style></head><body><header><h1>Digital Exposure Audit</h1><p>Private self-audit · observed evidence and practical next steps</p></header>'''
    page+=f'<div class="overview"><div><div class="score">{score if score is not None else "—"}<small> / 100</small></div><strong>{e(personal["band"].capitalize())} · partial assessment</strong></div><div><h2>What the evidence supports</h2><p>{complete} of {len(checks)} planned live checks completed. {personal["completed"]} of {personal["applicable"]} risk indicators known.</p><p>A priority index, not a probability of compromise. Unknown checks do not count as safe.</p></div></div>'
    page+=f'<section><h2>Priority actions</h2><ol>{next_steps}</ol><p class="muted">{e(personal["evidence"])} Password-related breach categories do not establish whether your current password is exposed.</p></section>'
    page+='<section><h2>Evidence</h2><div class="controls"><label for="filter">Show</label><select id="filter"><option value="all">All findings</option><option value="email">Email breaches</option><option value="username">Username candidates</option><option value="search">Search visibility</option></select><button id="expand">Expand all</button><button id="print">Print report</button><span id="visible-count" aria-live="polite"></span></div>' + (''.join(cards) or '<p>No adverse findings verified. Review coverage below.</p>')+'</section>'
    page+=f'<section><h2>Coverage and unavailable checks</h2><div class="table-wrap"><table><thead><tr><th>Check</th><th>Status</th><th>Observation</th></tr></thead><tbody>{coverage}</tbody></table></div><p>Unknown risk indicators: {e(unknown) or "None"}.</p><p>Account inventory: {e(inventory_text)}</p><p>Backend review: {e(backend_text)}</p>'
    page+=''.join('<p>'+e(x)+'</p>' for x in data['validation_gaps'])+'</section>'
    page+=f'<footer><p>Email evidence: <a href="https://haveibeenpwned.com/" rel="noreferrer">Have I Been Pwned</a>. {e(data["email_result_limit"])} Search indexes are incomplete. Sherlock matches are candidates, not proof of identity.</p><p>Risk rules: password corpus 40; breach history 10; credential category 20; sensitive identity/financial category 25; unintended public contact 10; unintended sensitive public data 25; no MFA 20; password reuse 15. Sum capped at 100. Repeated incidents do not multiply points. Backend risk is separate.</p><p>Generated {e(data["created_at"])}. Keep this report private. Checkboxes last only while this page is open and do not verify remediation.</p></footer>'
    page+='''<script>
    const all=[...document.querySelectorAll('.finding')];
    function filter(){const value=document.getElementById('filter').value;all.forEach(x=>x.hidden=value!=='all'&&x.dataset.kind!==value);document.getElementById('visible-count').textContent=all.filter(x=>!x.hidden).length+' findings shown';}
    document.getElementById('filter').addEventListener('change',filter);
    document.getElementById('expand').addEventListener('click',()=>{const open=all.some(x=>!x.open);all.forEach(x=>x.open=open);document.getElementById('expand').textContent=open?'Collapse all':'Expand all';});
    document.getElementById('print').addEventListener('click',()=>{all.forEach(x=>{x.open=true;x.hidden=false});window.print();filter()});filter();
    </script></body></html>'''
    markdown='# Remediation plan\n\nPrivate self-audit. Provider categories do not prove a current password is exposed.\n\n'
    markdown+='\n'.join('- '+title+' ('+points+'): '+action for title,action,points in actions)
    markdown+='\n\nUnknown: '+unknown+'\n\n'+data['email_result_limit']+'\n'
    return page,markdown
