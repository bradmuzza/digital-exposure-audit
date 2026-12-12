/* Load these helpers in the host's supported browser runtime. No hidden APIs. */
var exposureBrowser = {
  async collectHibp(tab, plan, check) {
    const base = {run_id:plan.run_id, check_id:check.id, kind:'email', provider:'hibp',
      observed_at:new Date().toISOString(), source_url:'https://haveibeenpwned.com/', method:'visible-browser-result'};
    try {
      if(check.kind!=='email' || check.provider!=='hibp' || !plan.checks.some(c=>c.id===check.id && c.target===check.target)) throw Error('Scope mismatch');
      await tab.goto('https://haveibeenpwned.com/');
      await tab.playwright.getByRole('textbox').fill(check.target);
      await tab.playwright.getByRole('button',{name:'Check',exact:true}).click();
      await tab.playwright.locator('#breachTimeline').waitFor({state:'visible',timeout:15000});
      const data = await tab.playwright.evaluate(() => {
        const visible = e => Boolean(e && e.getClientRects().length);
        const timeline=document.getElementById('breachTimeline');
        const count=[...document.querySelectorAll('#breachTimeline .result-count')].find(visible);
        const cards=[...document.querySelectorAll('#timelineItems .timeline-item')].filter(visible);
        return {visible:visible(timeline),count:visible(count)?count.innerText:null,
          text:timeline?.innerText||'',breaches:cards.map(e=>({title:e.querySelector('h5')?.innerText||'',
          url:[...e.querySelectorAll('a')].find(a=>a.innerText.includes('View Details'))?.href||'',
          data_classes:[...e.querySelectorAll('li')].map(l=>l.innerText.trim())}))};
      });
      return exposureBrowser.normaliseHibp(base,data);
    } catch (_) {
      return {...base,status:'unavailable',reason:'Browser lookup blocked, verification required, layout changed, or timed out. No bypass attempted.'};
    }
  },
  normaliseHibp(base,data) {
    const raw=String(data.count??'').replaceAll(',','').trim();
    const count=/^\d+$/.test(raw)?Number(raw):null;
    const positive=/Oh no.*pwned/isu.test(data.text);
    const negative=/Good news.*no pwnage found/isu.test(data.text);
    const complete=data.visible && count!==null && count<=1000 && Array.isArray(data.breaches) && data.breaches.length===count &&
      (count>0?positive:negative) && data.breaches.every(b=>b.title && /^https:\/\/haveibeenpwned\.com\/Breach\/[A-Za-z0-9_-]+$/.test(b.url) && b.data_classes.length);
    if(!complete) return {...base,status:'unavailable',reason:'Visible result was incomplete or inconsistent; no exposure conclusion.'};
    return {...base,status:'completed',reason:'Observed on the official browser page; data classes describe the incident, not necessarily every individual record.',count,breaches:data.breaches};
  }
};
if(typeof module!=='undefined') module.exports=exposureBrowser;
