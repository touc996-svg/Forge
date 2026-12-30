const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const code=fs.readFileSync('portal/forge-api/app/static/workspace.js','utf8');
const storage=new Map(),active=new Map(),revoked=[];
const identities={admin:{id:'a',name:'jacques',role:'admin',tenant:'forge',project:'demo'},approver:{id:'b',name:'demo-approver',role:'approver',tenant:'forge',project:'demo'}};
let sequence=0;
const valid={id:'fresh',action:'network.check',status:'pending',requester:'a',environment:'development',expires:Date.now()/1000+600,digest:'a',review:{}};
const expired={...valid,id:'old',expires:1};
function boot(){
 const elements=new Map();
 class E{constructor(){this.children=[];this.hidden=false;this.disabled=false;this.value='';this.textContent='';}append(...nodes){this.children.push(...nodes)}replaceChildren(...nodes){this.children=nodes}focus(){}reset(){this.value=''} }
 function get(id){if(!elements.has(id))elements.set(id,new E());return elements.get(id)}
 get('action').value='network.check';get('infra-action').value='terraform.plan';get('final-kind').value='service';get('workspace').hidden=true;
 const context=vm.createContext({
  document:{getElementById:get,createElement:()=>new E(),querySelectorAll:()=>[]},
  sessionStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v)},
  Date,AbortSignal,DOMException,console,
  fetch:async(url,options)=>{
    const path=url.replace('/api/v1/enterprise',''),credential=options.headers.Authorization.slice(7);
    let data={},status=200;
    if(path==='/session/connect'){const role=credential.replace('issued-','');if(!identities[role])status=401;else{const token='browser-'+(++sequence);active.set(token,identities[role]);data={token,expires:Date.now()/1000+3600}}}
    else if(!active.has(credential))status=401;
    else if(path==='/session/disconnect'){active.delete(credential);revoked.push(credential);data={revoked:true}}
    else if(path==='/me')data=active.get(credential);
    else if(path==='/registry')data={domains:[]};
    else if(path==='/plans')data=[expired,valid];
    else if(path==='/budget')data={limit_cents:0,committed_cents:0};
    else if(path==='/catalog')data=[];
    else if(path==='/audit')data={valid:true,count:0,events:[]};
    return {ok:status===200,status,json:async()=>data};
  }
 });
 vm.runInContext(code,context);
 return {get,context};
}
const flush=()=>new Promise(r=>setImmediate(r));
async function login(t,role){t.get('token').value='issued-'+role;await t.get('login').onsubmit({preventDefault(){}})}
(async()=>{
 let t=boot();await login(t,'admin');assert.equal(t.get('identity').textContent,'jacques · admin');assert.equal(t.get('workspace').hidden,false);
 assert.equal(t.get('plans').children[0].children[0].textContent,'network.check · expired');assert.equal(t.get('plans').children[0].children.length,3);
 t=boot();await flush();assert.equal(t.get('identity').textContent,'jacques · admin');
 t.get('add-account').onclick();await login(t,'approver');assert.equal(t.get('identity').textContent,'demo-approver · approver');assert.equal(t.get('proposal').hidden,true);
 t=boot();await flush();assert.equal(t.get('identity').textContent,'demo-approver · approver');
 t.get('account-switch').value='a';await t.get('account-switch').onchange();assert.equal(t.get('identity').textContent,'jacques · admin');
 assert.equal(t.get('proposal').hidden,false);assert(![...storage.values()].join('').includes('issued-'));
 await t.get('disconnect').onclick();assert.equal(revoked.length,2);assert.equal(active.size,0);
 t=boot();await flush();assert.equal(t.get('workspace').hidden,true);
 console.log('PASS: mocked frontend sign-in, refresh restoration, role switching, expired-plan display, disconnect-all, no issued-token persistence');
})().catch(e=>{console.error(e);process.exit(1)});
