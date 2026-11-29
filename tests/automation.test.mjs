import test from 'node:test';
import assert from 'node:assert/strict';
import { ProtonSetup, isProtonUrl } from '../extension/lib/onboarding.js';

function fixture() {
  const data = {}, calls = []; let id = 41;
  const chrome = { storage: { session: { get: async()=>structuredClone(data), set: async v=>Object.assign(data,structuredClone(v)) } },
    tabs: { create: async v=>{calls.push(['tab',v]);return {id:id++};}, update:async(...v)=>calls.push(['focus',...v]),get:async()=>({url:'https://account.protonvpn.com/signup?plan=free',status:'complete'}),sendMessage:async()=>{} } };
  const api=async(path,method,body)=>{calls.push([path,method,body]);if(path==='/v1/proton/setups' && method==='POST')return {id:'a'.repeat(32)};if(path.includes('/v1/proton/setups/'))return {email:'person@example.test',password:'private-password'};if(path==='/v1/accounts')return {id:'account1'};return {accounts:[],generatedAt:Date.now()};};
  return {setup:new ProtonSetup(chrome,api),data,calls,chrome};
}
const sender = (tabId=41,url='https://account.protonvpn.com/signup?plan=free',frameId=0)=>({tab:{id:tabId,incognito:false},url,frameId});
test('Proton authorization creates one tab and vault entry and never persists passwords in Chrome',async()=>{
 const f=fixture();await f.setup.start({email:'person@example.test',name:'Personal Proton'});
 assert.equal(f.calls.filter(c=>c[0]==='tab').length,1);assert.ok(f.calls.find(c=>c[0]==='/v1/proton/setups'));
 assert.equal(JSON.stringify(f.data).includes('password'),false);
 await assert.rejects(f.setup.start({email:'person@example.test'}),/already/i);
});
test('only exact trusted HTTPS origins, top frame, and authorized tab receive credentials',async()=>{
 const f=fixture();await f.setup.start({email:'person@example.test'});
 for(const s of [sender(42),sender(41,'https://account.protonvpn.com.attacker.test/'),sender(41,'http://account.protonvpn.com/'),sender(41,undefined,1),{...sender(),tab:{id:41,incognito:true}}])await assert.rejects(f.setup.content({type:'proton-connect'},s),/authorized/i);
 assert.equal((await f.setup.content({type:'proton-connect'},sender())).password,'private-password');
 assert.equal(isProtonUrl('https://account.proton.me/u/0/vpn/downloads'),true);
});
test('cancellation and expiry revoke content-script access without deleting saved sign-ins',async()=>{
 const f=fixture();await f.setup.start({email:'person@example.test'});await f.setup.cancel();
 await assert.rejects(f.setup.content({type:'proton-connect'},sender()),/authorized/i);
 assert.equal(f.calls.some(c=>c[1]==='DELETE'),false);
});
test('human checkpoints resume without new account creation and imports are idempotent',async()=>{
 const f=fixture();await f.setup.start({email:'person@example.test'});
 await f.setup.content({type:'proton-progress',stage:'verification'},sender());
 assert.equal(f.setup.public().stage,'verification');
 await f.setup.content({type:'proton-import',wireguard:'[Interface]\nPrivateKey = fixture\n[Peer]\nPublicKey = fixture'},sender());
 assert.equal(f.setup.public().stage,'complete');
 await assert.rejects(f.setup.content({type:'proton-import',wireguard:'second'},sender()),/authorized/i);
 assert.equal(f.calls.filter(c=>c[0]==='/v1/accounts').length,1);
 assert.equal(f.calls.find(c=>c[0]==='/v1/accounts')[2].setupId,'a'.repeat(32));
});
test('authorization expires and survives worker suspension without carrying credentials',async()=>{
 const f=fixture();await f.setup.start({email:'person@example.test'});
 const restored=new ProtonSetup(f.chrome,f.setup.api);await restored.init();
 assert.equal((await restored.content({type:'proton-connect'},sender())).email,'person@example.test');
 restored.session.expiresAt=0;
 assert.equal(restored.public().stage,'expired');
 await assert.rejects(restored.content({type:'proton-connect'},sender()),/authorized/i);
 await assert.rejects(restored.resume(),/authorization/i);
});
test('an unconfirmed submission keeps the authorized tab able to report progress',async()=>{
 // A stall is not a stop: the same document can advance later, and a stage of `attention` would
 // make every later message from the tab throw, which is what forced a human Resume.
 const f=fixture();await f.setup.start({email:'person@example.test'});
 await f.setup.content({type:'proton-progress',stage:'unconfirmed'},sender());
 assert.equal(f.setup.public().stage,'unconfirmed');
 await f.setup.content({type:'proton-progress',stage:'verification'},sender());
 assert.equal(f.setup.public().stage,'verification','the tab can still report the advance');
 await f.setup.content({type:'proton-progress',stage:'attention'},sender());
 await assert.rejects(f.setup.content({type:'proton-progress',stage:'verification'},sender()),/authorized/i);
 await assert.rejects(f.setup.content({type:'proton-progress',stage:'made-up'},sender()),/authorized|Invalid/i);
});
test('a Proton tab is not navigated while its new document is still loading',async()=>{
 // Chrome can drop a `tabs.update` URL change issued while the tab is still starting; the setup
 // tab then stayed on about:blank for the whole authorization window (seen in the browser suite
 // as a 45 s timeout on roughly one run in three).
 const f=fixture(),log=[],statuses=['loading','loading','complete'];
 f.chrome.tabs.get=async()=>{const status=statuses.shift()||'complete';log.push(`get:${status}`);return {id:41,status};};
 const update=f.chrome.tabs.update;
 f.chrome.tabs.update=async(...args)=>{log.push('update');return update(...args);};
 await f.setup.start({email:'person@example.test'});
 const first=log.indexOf('update');
 assert.ok(first>0,'the setup tab must be navigated');
 assert.ok(log.slice(0,first).includes('get:complete'),'navigation must wait for the blank document to finish loading');
});
test('the pause point is published from the tab, allowlisted, and cleared on resume',async()=>{
 // D20 says the flow must pause at a password, CAPTCHA, card or terms step and resume by itself.
 // Without a published point, nobody outside the tab (the options page, an agent's `state`) can
 // tell what it is waiting for — which is how the earlier staging run reported "not paused" while
 // the password page sat unfilled.
 const f=fixture();await f.setup.start({email:'person@example.test'});
 assert.equal(f.setup.public().pausePoint,null,'a fresh setup is not paused');
 assert.equal((await f.setup.content({type:'proton-pause',point:'password'},sender())).pausePoint,'password');
 assert.equal(f.setup.public().pausePoint,'password');
 // Persisted across a worker suspension, so the point survives the MV3 worker going idle.
 const restored=new ProtonSetup(f.chrome,f.setup.api);await restored.init();
 assert.equal(restored.public().pausePoint,'password');
 // Arbitrary page text must never reach state: only the machine's own points are accepted.
 for(const bad of ['make up','password: type yours','<b>x</b>',42]) await assert.rejects(
   f.setup.content({type:'proton-pause',point:bad},sender()),/Invalid pause point/i);
 assert.equal(f.setup.public().pausePoint,'password','a refused value leaves the real point alone');
 await f.setup.content({type:'proton-pause',point:null},sender());
 assert.equal(f.setup.public().pausePoint,null,'solving the step clears the point without a Resume');
});
test('the page shape the tab reports is bounded and never carries page text',async()=>{
 // Staging a live flow used to be guesswork: "stage: login" could mean an unrendered form or a
 // pressed Continue that moved nothing. The tab now reports flags and a few labels, sanitised here.
 const f=fixture();await f.setup.start({email:'person@example.test'});
 const reported=await f.setup.content({type:'proton-progress',stage:'login',detail:{
   path:'/login',emailField:true,passwordField:false,submit:true,clicked:false,
   buttons:['Continue','Continue','Trouble signing in?','a'.repeat(80),'','Terms|Privacy policy','seventh'],
   value:'typed-secret-not-allowed',inputValues:['secret'],
 }},sender());
 assert.deepEqual(reported.detail,{
   path:'/login',emailField:true,passwordField:false,submit:true,clicked:false,error:'',
   buttons:['Continue','Continue','Trouble signing in?','a'.repeat(32),'Terms|Privacy policy','seventh'],
 },'only the allowlisted flags and six capped labels survive');
 assert.equal(JSON.stringify(reported).includes('typed-secret-not-allowed'),false);
 assert.equal(JSON.stringify(reported).includes('inputValues'),false);
 // Persisted with the session, so an agent can read it after the worker was suspended.
 const restored=new ProtonSetup(f.chrome,f.setup.api);await restored.init();
 assert.equal(restored.public().detail.buttons[0],'Continue');
 // A non-object or a page-supplied path that is not a path cannot become a link or a script.
 const hostile=await f.setup.content({type:'proton-progress',stage:'login',detail:{path:'javascript:alert(1)',emailField:'true',buttons:'not-an-array'}},sender());
 assert.deepEqual(hostile.detail,{path:'',emailField:false,passwordField:false,submit:false,clicked:false,error:'',buttons:[]});
 // A stopped flow says why, bounded, so "nothing happened" is answerable from state alone.
 const stopped=await f.setup.content({type:'proton-progress',stage:'login',detail:{error:'x'.repeat(400)}},sender());
 assert.equal(stopped.detail.error.length,120);
 // Progress without a detail keeps the last one instead of blanking it on every tick.
 await f.setup.content({type:'proton-progress',stage:'login'},sender());
 assert.equal(f.setup.public().detail.path,'');
 assert.equal((await f.setup.content({type:'proton-progress',stage:'generating',detail:null},sender())).detail,null,
   'an explicit null clears the report');
});
