"""Optional private interactive companion to the text/PDF report."""
from html import escape as e
from readable_report import build, markdown

def render(data):
    sections=build(data); rendered=[]
    for i,section in enumerate(sections):
        cards=[]
        for row in section['items']:
            content=''.join('<p>'+e(p)+'</p>' for p in row['paragraphs'])
            content+=''.join('<p><a href="'+e(url,quote=True)+'" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">'+e(label)+' ↗</a></p>' for label,url in row['links'])
            if i==1:
                content+='<label><input type="checkbox"> Action taken (temporary note; recheck to verify)</label>'
            cards.append('<details class="finding" data-kind="'+e(row['kind'])+'" open><summary>'+e(row['title'])+'</summary>'+content+'</details>')
        rendered.append(f'<section id="section-{i}"><h2>{e(section["title"])}</h2>'+''.join(cards)+'</section>')
    nav='<nav aria-label="Report sections">'+''.join(f'<a href="#section-{i}">{e(s["title"])}</a>' for i,s in enumerate(sections))+'</nav>'
    page='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Digital Exposure Audit</title><style>
:root{color-scheme:light;font-family:system-ui,sans-serif;color:#171717;background:#eaf0fa}*{box-sizing:border-box}body{max-width:880px;margin:0 auto;padding:32px 24px;line-height:1.6}h1{font-size:32px;margin:0 0 8px}h2{font-size:24px;margin:0 0 16px}p{margin:8px 0 16px}a{color:#254d84;overflow-wrap:anywhere}header{margin-bottom:24px}nav{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0}nav a{padding:8px;background:#fff;border-radius:4px}section{margin:32px 0;scroll-margin-top:16px}.finding{background:#fff;border:1px solid #a6bce0;border-radius:8px;padding:16px;margin-bottom:12px;overflow-wrap:anywhere}.finding[hidden]{display:none}summary{cursor:pointer;font-weight:650;font-size:18px}button,select{font:inherit;border:1px solid #617391;border-radius:4px;padding:8px 12px;background:white;color:#171717;cursor:pointer}.controls{display:flex;gap:12px;flex-wrap:wrap}a:focus-visible,button:focus-visible,select:focus-visible,summary:focus-visible{outline:3px solid #315583;outline-offset:3px}.muted{color:#475161}@media(max-width:480px){body{padding:24px 16px}h1{font-size:28px}h2{font-size:22px}}@media print{body{background:white;color:black;padding:0}.controls,nav{display:none}details{break-inside:avoid}a{color:black}}
</style></head><body><header><p class="muted">PRIVATE SELF-AUDIT · BETA</p><h1>Digital Exposure Audit</h1><p>The PDF and text report contain the same findings. This dashboard is an optional companion.</p></header><div class="controls"><label>Show <select id="filter"><option value="all">All report sections</option><option value="email">Breach findings</option><option value="account">Account list</option><option value="search">Exact searches</option></select></label><button id="expand">Expand all</button><button id="collapse">Collapse all</button><button id="print">Print / Save PDF</button></div>'''+nav+''.join(rendered)+'''<script>
const cards=[...document.querySelectorAll('.finding')];document.querySelector('#filter').onchange=event=>{const v=event.target.value;for(const c of cards)c.hidden=v!=='all'&&c.dataset.kind!==v;for(const s of document.querySelectorAll('section'))s.hidden=![...s.querySelectorAll('.finding')].some(c=>!c.hidden);};document.querySelector('#expand').onclick=()=>cards.forEach(c=>c.open=true);document.querySelector('#collapse').onclick=()=>cards.forEach(c=>c.open=false);document.querySelector('#print').onclick=()=>window.print();document.querySelector('nav').onclick=()=>{document.querySelector('#filter').value='all';cards.forEach(c=>c.hidden=false);document.querySelectorAll('section').forEach(s=>s.hidden=false);};
</script></body></html>'''
    return page,markdown([dict(title='Appropriate actions to take',items=sections[1]['items'])])
