const test=require('node:test');const assert=require('node:assert/strict');
const b=require('../skills/digital-exposure-audit/scripts/browser_checks.js');
const card={title:'Fictional',url:'https://haveibeenpwned.com/Breach/Fictional',data_classes:['Passwords']};
test('visible positive evidence',()=>assert.equal(b.normaliseHibp({}, {visible:true,count:'1',text:'Oh no — pwned!',breaches:[card]}).status,'completed'));
test('hidden page templates cannot be findings',()=>assert.equal(b.normaliseHibp({}, {visible:false,count:'0',text:'Good news - no pwnage found',breaches:[]}).status,'unavailable'));
test('inconsistent card count is unavailable',()=>assert.equal(b.normaliseHibp({}, {visible:true,count:'2',text:'Oh no — pwned!',breaches:[card]}).status,'unavailable'));
test('loading cannot be a clean result',()=>assert.equal(b.normaliseHibp({}, {visible:true,count:'0',text:'Loading',breaches:[]}).status,'unavailable'));
test('explicit visible negative result',()=>assert.equal(b.normaliseHibp({}, {visible:true,count:'0',text:'Good news - no pwnage found',breaches:[]}).count,0));
test('empty count is not zero',()=>assert.equal(b.normaliseHibp({}, {visible:true,count:'',text:'Good news - no pwnage found',breaches:[]}).status,'unavailable'));
test('unsafe source rejected',()=>assert.equal(b.normaliseHibp({}, {visible:true,count:'1',text:'Oh no — pwned!',breaches:[{...card,url:'javascript:alert(1)'}]}).status,'unavailable'));
test('blocked browser continues without bypass',async()=>{
 const plan={run_id:'test',checks:[{id:'hibp:0',kind:'email',provider:'hibp',target:'fictional@example.invalid'}]};
 const r=await b.collectHibp({goto:async()=>{throw Error('blocked')}},plan,plan.checks[0]);assert.equal(r.status,'unavailable');assert.equal(r.count,undefined);
});
