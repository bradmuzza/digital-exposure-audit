/* Native host-browser helpers. No credentials, hidden endpoints or challenge bypass. */
var siteBrowserChecks = {
  async instagram(tab, plan, check) {
    if(check.kind!=='username'||!plan.checks.some(c=>c.id===check.id&&c.target===check.target)) throw Error('Scope mismatch');
    const url='https://www.instagram.com/'+check.target+'/';
    if(await tab.url()!==url) await tab.goto(url);
    await tab.playwright.locator('main h2').waitFor({state:'visible',timeout:15000});
    const close=tab.playwright.getByRole('button',{name:'Close',exact:true});
    if(await close.isVisible()) await close.click();
    const observed=await tab.playwright.evaluate(()=>({url:location.href,
      headings:[...document.querySelectorAll('main h2')].filter(e=>e.getClientRects().length).map(e=>e.innerText.trim()),
      links:[...document.querySelectorAll('main a')].filter(e=>e.getClientRects().length).map(e=>e.getAttribute('href'))}));
    return siteBrowserChecks.normaliseInstagram(plan,check,observed);
  },
  normaliseInstagram(plan,check,data) {
    if(data.url!=='https://www.instagram.com/'+check.target+'/' || !data.headings.includes(check.target) || !data.links.includes('/'+check.target+'/')) throw Error('Profile not verified');
    return {run_id:plan.run_id,check_id:check.id,site:'Instagram',status:'candidate',method:'visible-browser-result',observed_at:new Date().toISOString(),source_url:data.url,signal:'exact-profile-heading-and-link'};
  },
  // Normalise an already observed page only; never submit login/Continue.
  normaliseAtlassian(plan,check,data) {
    const url=new URL(data.url);
    if(url.origin!=='https://id.atlassian.com' || !url.pathname.startsWith('/login') || !data.text.includes(check.target) || !data.text.includes('Your Trello account now requires you to log in with your new Atlassian account.')) throw Error('No explicit existing-account signal');
    return {run_id:plan.run_id,check_id:check.id,site:'Atlassian',status:'candidate',method:'visible-browser-result',observed_at:new Date().toISOString(),source_url:'https://id.atlassian.com/login',signal:'explicit-existing-trello-account'};
  }
};
if(typeof module!=='undefined')module.exports=siteBrowserChecks;
