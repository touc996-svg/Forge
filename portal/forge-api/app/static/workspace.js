"use strict";
const $ = id => document.getElementById(id);
let token = "", identity = null, registry = null, generation = 0;
const sessionKey="forge.browser.sessions.v1";
let accounts=[], selected="";
function restoreAccounts(){
  try{
    const saved=JSON.parse(sessionStorage.getItem(sessionKey)||"{}");
    accounts=Array.isArray(saved.accounts)?saved.accounts.filter(a=>a&&typeof a.id==="string"&&typeof a.token==="string"&&typeof a.name==="string"&&typeof a.role==="string"&&Number.isFinite(a.expires)&&a.expires>Date.now()/1000).slice(0,4):[];
    selected=accounts.some(a=>a.id===saved.selected)?saved.selected:"";
  }catch{accounts=[];selected=""}
}
function saveAccounts(){
  try{sessionStorage.setItem(sessionKey,JSON.stringify({accounts,selected}))}catch{}
}
function accountOptions(){
  for(const id of ["account-switch","saved-account"]){
    const select=$(id);select.replaceChildren();
    const hint=el("option",id==="account-switch"?"Switch account…":"Choose connected account…");hint.value="";select.append(hint);
    for(const a of accounts){const option=el("option",a.name+" · "+a.role);option.value=a.id;select.append(option)}
    select.value=id==="account-switch"?selected:"";
  }
  $("saved-account-label").hidden=!accounts.length;
}
function forgetAccount(id){
  accounts=accounts.filter(a=>a.id!==id);if(selected===id)selected="";
  saveAccounts();accountOptions();
}
const samples = {
  "network.firewall.evaluate": {rules:[{direction:"ingress",cidr:"10.0.0.0/24",protocol:"tcp",from_port:443,to_port:443}]},
  "operations.runbook.execute": {name:"",version:1,digest:""},
  "workflow.queue": {name:"",version:1,digest:"",timeout_seconds:300},
  "network.route.evaluate": {networks:[{name:"internal",cidr:"10.0.0.0/24"}],routes:[{network:"internal",destination:"10.1.0.0/24",next_hop:"10.0.0.1"}]},
  "finance.reserve": {name:"planning-demo",quantity:1,unit_cents:0,rate_source_digest:"",ttl_seconds:600},
  "finance.release": {name:"planning-demo"},
  "secret.rotate":{name:"",candidate_verifier:"",base_version:0},
  "dev.lease": {name:"demo-app",template:"",version:1,digest:"",ttl_seconds:600},
  "dev.release": {id:""},
  "artifact.publish": {id:"",name:"demo-app",version:"v1",digest:""},
  "finance.reconcile": {name:"planning-demo",cost_record:"",cost_digest:""},
  "network.check": {cidrs:["10.0.0.0/24","10.0.1.0/24"]},
  "artifact.digest": {content:"synthetic artifact"},
  "catalog.register": {name:"demo-service",owner:"platform",repository:"https://github.com/example/demo",lifecycle:"experimental"},
  "policy.workload": {run_as_non_root:true,read_only_root:true,allow_privilege_escalation:false,drop_all:true,image:"example@sha256:"+"0".repeat(64)}
};
function el(tag,text){const node=document.createElement(tag);node.textContent=text;return node}
function report(text){$("notice").textContent=text}
async function request(path,credential,method="GET",body,signal){
  const response=await fetch("/api/v1/enterprise"+path,{method,headers:{"Authorization":"Bearer "+credential,"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body),cache:"no-store",signal});
  const data=await response.json();
  if(!response.ok){const error=Error(typeof data.detail==="string"?data.detail:"Request rejected");error.status=response.status;throw error}
  return data;
}
async function api(path,method="GET",body){
  const active=generation, credential=token;
  if(!credential)throw new DOMException("Session ended","AbortError");
  try{
    const result=await request(path,credential,method,body);
    if(active!==generation)throw new DOMException("Session ended","AbortError");
    return result;
  }catch(error){
    if(active!==generation)throw new DOMException("Session ended","AbortError");
    if(error.status===401 && path!=="/step-up"){forgetAccount(selected);reset();accountOptions();$("signin-notice").textContent="This session expired or was revoked. Choose another connected account or connect again."}
    throw error;
  }
}
function safe(fn){return async event=>{event?.preventDefault();const active=generation;try{await fn()}catch(e){if(e.name==="AbortError"||active!==generation)return;if(identity)report(e.message);else $("signin-notice").textContent=e.message}}}
function reset(){
  // Clear access and make sign-in visible first, independent of optional panels.
  generation++;token="";identity=null;registry=null;
  $("workspace").hidden=true;$("signin").hidden=false;$("identity").textContent="Signed out";
  $("signin-notice").textContent="";$("nav").replaceChildren();$("scope").textContent="";
  $("notice").textContent="";$("budget").textContent="";
  for(const form of document.querySelectorAll("form"))form.reset();
  for(const id of ["plans","catalog","audit","feature","backup-result","predictive-result","mapping-result","workflow-results","reserve-results","graph-results","evidence-results","engineering-result","final-records","final-cost","devops-result","devops-profile","tls-result","tls-profile","kube-profile","kube-result","dora-result","compliance-result","infra-profiles","infra-jobs","infra-inventory","infra-modules","module-diff-result"])$(id)?.replaceChildren();
  $("token").value="";$("password").value="";$("infra-password").value="";
  $("action").onchange();$("infra-action").onchange();$("final-kind").onchange();
  overview();
}
function overview(){$("final-panel").hidden=true;$("infra-panel").hidden=true;$("heading").textContent="Operations overview";$("operations").hidden=false;$("feature").hidden=true;}
function feature(f){$("final-panel").hidden=true;$("infra-panel").hidden=true;$("heading").textContent=f.name;$("operations").hidden=true;$("feature").hidden=false;$("feature").replaceChildren();for(const c of f.capabilities){const a=el("article","");a.append(el("strong",c.id+" · "+c.name),el("p",c.status.replaceAll("_"," ")),el("small",c.known_limitations));$("feature").append(a)}}
function menu(){const nav=$("nav");nav.replaceChildren();const b=el("button","Operations overview");b.onclick=overview;nav.append(b);const infra=el("button","Infrastructure execution");infra.onclick=safe(async()=>{ $("final-panel").hidden=true;$("heading").textContent="Infrastructure execution";$("operations").hidden=true;$("feature").hidden=true;$("infra-panel").hidden=false;$("infra-submit").hidden=!["operator","admin"].includes(identity.role);$("module-form").hidden=identity.role!=="admin";if(!$("infra-params").value)$("infra-action").onchange();await infraRefresh()});nav.append(infra);const final=el("button","Governed records");final.onclick=safe(async()=>{$("heading").textContent="Governed records";$("operations").hidden=true;$("infra-panel").hidden=true;$("feature").hidden=true;$("final-panel").hidden=false;$("final-submit").hidden=!["operator","admin"].includes(identity.role);if(!$("final-data").value)$("final-kind").onchange();await finalRefresh()});nav.append(final);for(const domain of registry.domains){const details=el("details","");details.append(el("summary",domain.name));for(const f of domain.features){const btn=el("button",f.name);btn.onclick=()=>feature(f);details.append(btn)}nav.append(details)}}
async function refresh(){
  const active=token;
  const [budget,plans,catalog,audit]=await Promise.all([api("/budget"),api("/plans"),api("/catalog"),api("/audit")]);
  if(token!==active)return;
  $("budget").textContent=budget.limit_cents===null?"No budget approved":budget.committed_cents+" / "+budget.limit_cents+" cents committed (local)";
  $("plans").replaceChildren();
  if(!plans.length)$("plans").append(el("p","No submitted plans."));
  for(const p of plans){const row=el("div","");row.className="record";
    const expired=["pending","approved"].includes(p.status)&&(p.expires<=Date.now()/1000||(p.status==="approved"&&p.approval_expires<=Date.now()/1000));
    row.append(el("strong",p.action+" · "+(expired?"expired":p.status)),el("pre",JSON.stringify({id:p.id,digest:p.digest,environment:p.environment,review:p.review,result:p.result},null,2)));
    if(expired){row.append(el("p","Expired — submit a new plan for independent approval."));$("plans").append(row);continue}
    const actions=[];if(p.status==="pending"&&p.requester!==identity.id&&["approver","admin"].includes(identity.role)&&(p.environment!=="staging"||identity.role==="admin"))actions.push("approve");if(p.status==="approved"&&p.requester===identity.id&&["operator","admin"].includes(identity.role))actions.push("execute");if(["approved","pending"].includes(p.status)&&["operator","admin"].includes(identity.role)&&(p.requester===identity.id||identity.role==="admin"))actions.push("cancel");
    for(const verb of actions){const b=el("button",verb);b.onclick=safe(async()=>{await api("/plans/"+p.id+"/"+verb,"POST",{digest:p.digest});report("Plan "+verb+" completed");await refresh()});row.append(b)}$("plans").append(row);}
  $("catalog").replaceChildren(el("pre",catalog.length?JSON.stringify(catalog,null,2):"No registered services."));
  $("audit").replaceChildren(el("p",(audit.valid?"HMAC chain verified":"Audit chain integrity failure")+" · "+audit.count+" stored events"),el("pre",JSON.stringify(audit.events,null,2)));
}
async function activateAccount(account){
  reset();selected=account.id||"";token=account.token;saveAccounts();
  const active=generation;
  const [me,features]=await Promise.all([api("/me"),api("/registry")]);
  if(active!==generation)throw new DOMException("Session ended","AbortError");
  identity=me;registry=features;
  const previous=accounts.find(a=>a.id===me.id);
  accounts=accounts.filter(a=>a.id!==me.id);
  accounts.push({id:me.id,name:me.name,role:me.role,token:account.token,expires:account.expires});
  selected=me.id;saveAccounts();accountOptions();
  // Reconnecting the same identity replaces only its old browser session.
  if(previous&&previous.token!==token)request("/session/disconnect",previous.token,"POST",undefined,AbortSignal.timeout(10000)).catch(()=>{});
  $("identity").textContent=identity.name+" · "+identity.role;
  $("scope").textContent=identity.tenant+" / "+identity.project;
  const canRequest=["operator","admin"].includes(identity.role);
  $("budgetForm").hidden=identity.role!=="admin";$("proposal").hidden=!canRequest;
  $("proposal-permission").hidden=canRequest;
  $("proposal-permission").textContent=identity.role==="approver"?"Approver access: review pending independent approvals below. Switch to an operator or admin account to request or execute plans.":"Viewer access: read-only. Switch to an operator account to request plans.";
  menu();overview();await refresh();
  if(active!==generation)throw new DOMException("Session ended","AbortError");
  $("signin").hidden=true;$("workspace").hidden=false;
}
async function chooseAccount(id){
  const account=accounts.find(a=>a.id===id);
  if(!account)return;
  if(account.expires<=Date.now()/1000){forgetAccount(id);reset();accountOptions();$("signin-notice").textContent="Session expired. Connect again.";return}
  $("connect").disabled=true;
  try{await activateAccount(account)}
  catch(e){reset();accountOptions();$("signin-notice").textContent=e.name==="AbortError"?"Session unavailable. Choose another account or connect again.":e.message}
  finally{$("connect").disabled=false}
}
$("account-switch").onchange=()=>chooseAccount($("account-switch").value);
$("saved-account").onchange=()=>chooseAccount($("saved-account").value);
$("add-account").onclick=()=>{
  if(accounts.length>=4){report("Disconnect before adding more than four accounts.");return}
  reset();accountOptions();$("signin-notice").textContent="Enter the other account’s issued token, or choose an existing account.";$("token").focus();
};
$("login").onsubmit=async event=>{
  event.preventDefault();
  if($("connect").disabled)return;
  if(accounts.length>=4){$("signin-notice").textContent="Disconnect before adding more than four accounts.";return}
  $("connect").disabled=true;$("signin-notice").textContent="Connecting…";
  const issued=$("token").value.trim();$("token").value="";
  let browserToken="";
  try{
    const session=await request("/session/connect",issued,"POST",undefined,AbortSignal.timeout(15000));
    browserToken=session.token;
    await activateAccount({token:browserToken,expires:session.expires});
  }catch(e){
    if(browserToken){const failed=accounts.find(a=>a.token===browserToken);if(failed)forgetAccount(failed.id);try{await request("/session/disconnect",browserToken,"POST",undefined,AbortSignal.timeout(10000))}catch{}}
    reset();accountOptions();$("signin-notice").textContent=e.message;
  }finally{$("connect").disabled=false}
};
$("disconnect").onclick=async()=>{
  const credentials=[...new Set([...accounts.map(a=>a.token),token].filter(Boolean))];
  accounts=[];selected="";saveAccounts();reset();accountOptions();$("connect").disabled=true;
  $("signin-notice").textContent="Disconnecting…";
  try{
    const outcomes=await Promise.allSettled(credentials.map(credential=>request("/session/disconnect",credential,"POST",undefined,AbortSignal.timeout(10000))));
    const uncertain=outcomes.some(result=>result.status==="rejected"&&result.reason.status!==401);
    $("signin-notice").textContent=uncertain?"Browser signed out. Some server revocations could not be confirmed; those sessions expire automatically.":"Disconnected. All connected accounts signed out.";
  }finally{$("connect").disabled=false;$("token").focus()}
};
$("reload").onclick=safe(refresh);
$("step").onsubmit=safe(async()=>{const password=$("password").value;$("password").value="";await api("/step-up","POST",{password});report("Step-up verified for five minutes")});
$("budgetForm").onsubmit=safe(async()=>{await api("/budget","PUT",{limit_cents:Number($("limit").value)});report("Budget saved");await refresh()});
$("action").onchange=()=>{$("params").value=JSON.stringify(samples[$("action").value],null,2)};
$("action").onchange();
$("proposal").onsubmit=safe(async()=>{await api("/plans","POST",{environment:$("environment").value,action:$("action").value,parameters:JSON.parse($("params").value)});report("Plan submitted");await refresh()});


const infraSamples={
 "terraform.plan":{resources:{demo:"synthetic-local-value"}},
 "terraform.backup":{},
 "ansible.check":{content:"synthetic managed configuration"},
 "cloud.discover":{profile:"approved-profile"},
 "terraform.apply":{source_id:""},
 "terraform.remediate":{source_id:""},
 "terraform.restore":{source_id:""},
 "ansible.apply":{source_id:""},
 "container.inspect":{profile:"approved-local"},
 "container.start":{source_id:"",container_id:""},
 "container.stop":{source_id:"",container_id:""},
 "container.optimize":{source_id:"",container_id:"",nano_cpus:750000000},
 "provider.review":{profile:""},
 "github.dispatch":{source_id:""},
 "github.cancel":{source_id:""},
 "azure.run":{source_id:""},
 "argo.sync":{source_id:""},
 "billing.discover":{profile:"",start:"2026-01-01",end:"2026-01-02"},
 "ingress.review":{profile:"approved-local"},
 "ingress.apply":{source_id:""}
};
$("infra-action").onchange=()=>{$("infra-params").value=JSON.stringify(infraSamples[$("infra-action").value],null,2)};
$("infra-action").onchange();
async function inventoryRefresh(){
 const active=token;const result=await api("/infra/inventory?q="+encodeURIComponent($("infra-query").value));
 if(token!==active)return;const target=$("infra-inventory");target.replaceChildren();
 if(!result.length)target.append(el("p","No successful live discovery snapshots."));
 for(const snapshot of result){const section=el("div","");section.className="record";section.append(el("strong",snapshot.provider+" / "+snapshot.profile),el("p","Source job "+snapshot.snapshot_id+" · "+new Date(snapshot.observed_at*1000).toLocaleString()));
  if(snapshot.drift)section.append(el("p","Drift: "+snapshot.drift.added.length+" added, "+snapshot.drift.removed.length+" removed, "+snapshot.drift.changed.length+" changed"));
  else section.append(el("p","A second successful snapshot is required to measure drift."));
  for(const r of snapshot.resources){const row=el("div","");row.className="record";row.append(el("strong",r.kind+" · "+(r.name||r.id)),el("p","State: "+(r.status||"unavailable")+" · Location: "+(r.location||"unavailable")),el("pre",JSON.stringify({id:r.id,owner:r.owner,relationships:r.relationships,configuration:r.configuration},null,2)));section.append(row)}
  target.append(section);
 }
}
async function infraRefresh(){
 const active=token;const [jobs,profiles,modules]=await Promise.all([api("/infra/jobs"),api("/infra/profiles"),api("/infra/modules")]);
 if(token!==active)return; $("infra-profiles").replaceChildren();if(!profiles.length)$("infra-profiles").append(el("p","No live cloud profiles authorized."));
 for(const p of profiles){const row=el("div","");row.className="record";row.append(el("strong",p.provider+" / "+p.name));if(["operator","admin"].includes(identity.role)){const b=el("button","Request discovery");b.onclick=()=>{$("infra-action").value="cloud.discover";$("infra-workspace").value="cloud";$("infra-params").value=JSON.stringify({profile:p.name},null,2)};row.append(b)}$("infra-profiles").append(row)}
 $("infra-modules").replaceChildren();if(!modules.length)$("infra-modules").append(el("p","No local module versions."));
 for(const m of modules){const row=el("div","");row.className="record";row.append(el("strong",m.name+" @ "+m.version),el("pre",JSON.stringify(m.definition,null,2)));if(["operator","admin"].includes(identity.role)){const b=el("button","Plan pinned module");b.onclick=()=>{$("infra-action").value="terraform.plan";$("infra-params").value=JSON.stringify({name:m.name,version:m.version,inputs:Object.fromEntries(m.definition.variables.map(v=>[v,""]))},null,2);$("infra-params").focus()};row.append(b)}$("infra-modules").append(row)}
 $("infra-jobs").replaceChildren();
 if(!jobs.length)$("infra-jobs").append(el("p","No infrastructure jobs."));
 for(const j of jobs){
  const row=el("div","");row.className="record";
  row.append(el("strong",j.action+" · "+j.status),el("pre",JSON.stringify({id:j.id,digest:j.digest,workspace:j.workspace,review:j.review,result:j.result,error:j.error},null,2)));
  const actions=[];
  if(j.status==="pending"&&j.requester!==identity.id&&["admin","approver"].includes(identity.role))actions.push("approve");
  if(j.status==="approved"&&j.requester===identity.id)actions.push("queue");
  if(["pending","approved","queued","running"].includes(j.status)&&(j.requester===identity.id||identity.role==="admin"))actions.push("cancel");
  for(const verb of actions){const b=el("button",verb);b.onclick=safe(async()=>{await api("/infra/jobs/"+j.id+"/"+verb,"POST",{digest:j.digest});report("Job transition recorded");await infraRefresh()});row.append(b)}
  const next={"terraform.plan":"terraform.apply","terraform.backup":"terraform.restore","ansible.check":"ansible.apply"}[j.action];
  if(j.status==="succeeded"&&next&&j.result?.policy_decision?.allowed!==false&&["admin","operator"].includes(identity.role)){const b=el("button","Request "+next);b.onclick=()=>{$("infra-action").value=next;$("infra-workspace").value=next==="terraform.restore"?"recovery":j.workspace;$("infra-params").value=JSON.stringify({source_id:j.id},null,2);$("infra-workspace").focus()};row.append(b)}
  if(j.action==="terraform.plan"&&j.status==="succeeded"&&j.result?.has_changes&&j.result?.policy_decision?.allowed&&["admin","operator"].includes(identity.role)){const b=el("button","Review governed remediation");b.onclick=safe(async()=>{const active=token;const result=await api("/infra/remediation/"+j.id);if(active!==token)return;row.append(el("pre",JSON.stringify(result,null,2)));$("infra-action").value="terraform.remediate";$("infra-workspace").value=j.workspace;$("infra-params").value=JSON.stringify({source_id:j.id},null,2)});row.append(b)}
  $("infra-jobs").append(row);
 }
 await inventoryRefresh();
}
$("infra-refresh").onclick=safe(infraRefresh);
$("infra-search").onsubmit=safe(inventoryRefresh);
$("infra-submit").onsubmit=safe(async()=>{await api("/infra/jobs","POST",{workspace:$("infra-workspace").value,action:$("infra-action").value,parameters:JSON.parse($("infra-params").value)});report("Infrastructure job submitted");await infraRefresh()});
$("module-form").onsubmit=safe(async()=>{await api("/infra/modules","POST",{name:$("module-name").value,version:$("module-version").value,variables:$("module-vars").value.split(",").map(x=>x.trim())});report("Module registered");await infraRefresh()});
$("module-diff").onsubmit=safe(async()=>{const result=await api("/infra/modules/"+encodeURIComponent($("diff-name").value)+"/compare?old="+encodeURIComponent($("diff-old").value)+"&new="+encodeURIComponent($("diff-new").value));$("module-diff-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

$("infra-step").onsubmit=safe(async()=>{const password=$("infra-password").value;$("infra-password").value="";await api("/step-up","POST",{password});report("Step-up verified for five minutes")});

const finalSamples={
 service:{owner:"platform",dependencies:[],documentation:"https://github.com/example/demo",lifecycle:"experimental"},
 slo:{service:"demo-service",target_ppm:999000,window_seconds:86400,minimum_requests:100},
 cost:{environment:"development",owner:"platform",provider:"local",period:"2026-12",cents:0,source_digest:""},
 incident:{service:"demo-service",severity:"medium",state:"open",evidence:[]},
 finding:{owner:"platform",control:"AC-2",severity:"high",state:"open",evidence:[]},
 environment:{service:"demo-service",environment:"development",image_digest:"",replicas:1},
 runbook:{steps:[{action:"network.check",parameters:{cidrs:["10.0.0.0/24","10.0.1.0/24"]}}]},
 "terraform-policy":{max_changes:20,max_deletes:0,allow_update:true},
 "backup-policy":{interval_hours:24,retention_hours:168},
 "control-mapping":{framework:"internal",requirement:"backup-01",references:[{kind:"backup-policy",name:"demo",version:1,digest:""}]},
 template:{template:"python-api",revision:1},
 deployment:{service:"demo-service",environment:"staging",deployed:0,committed:null,status:"success",recovered:null,rework:null,source_digest:""}
};
$("final-kind").onchange=()=>{$("final-data").value=JSON.stringify(finalSamples[$("final-kind").value],null,2)};
$("final-kind").onchange();
$("final-submit").onsubmit=safe(async()=>{
 const kind=$("final-kind").value;
 const plan=await api("/plans","POST",{environment:"development",action:"operations."+kind,parameters:{name:$("final-name").value,base_version:Number($("final-version").value),data:JSON.parse($("final-data").value)}});
 report("Record proposal "+plan.id+" submitted. Review and transition it in Operations overview.");
 overview();await refresh();
});
async function finalRefresh(){
 const active=token;
 const kind=$("final-filter").value;
 const [rows,cost,profiles,tls,kube]=await Promise.all([api("/operations/records/"+kind+"?history="+$("final-history").checked),api("/operations/cost-report"),api("/operations/devops/profiles"),api("/operations/tls/profiles"),api("/operations/kubernetes/profiles")]);
 if(token!==active)return;
 $("final-records").replaceChildren();
 $("devops-profile").replaceChildren();for(const profile of profiles){const option=el("option",profile.provider+" / "+profile.name);option.value=profile.name;$("devops-profile").append(option)}$("devops-read").hidden=!["operator","admin"].includes(identity.role)||!profiles.length;if(!profiles.length)$("devops-result").replaceChildren(el("p","No approved provider profiles configured."));
 $("tls-profile").replaceChildren();for(const profile of tls){const option=el("option",profile.name);option.value=profile.name;$("tls-profile").append(option)}$("predictive-report").hidden=!tls.length;$("tls-probe").hidden=!["operator","admin"].includes(identity.role)||!tls.length;if(!tls.length)$("tls-result").replaceChildren(el("p","No approved TLS endpoint profiles configured."));
 $("kube-profile").replaceChildren();for(const profile of kube){const option=el("option",profile.name+" / "+profile.namespace);option.value=profile.name;$("kube-profile").append(option)}$("kube-read").hidden=!["operator","admin"].includes(identity.role)||!kube.length;if(!kube.length)$("kube-result").replaceChildren(el("p","No approved Kubernetes profiles configured."));
 if(!rows.length)$("final-records").append(el("p","No approved records for this type."));
 for(const row of rows){
  const item=el("div","");item.className="record";
  item.append(el("strong",row.name+" · revision "+row.version),el("p","Recorded "+new Date(row.created*1000).toLocaleString()+" · SHA-256 "+row.digest),el("pre",JSON.stringify(row.payload,null,2)));
  if(["operator","admin"].includes(identity.role)){
   const b=el("button","Request revision");b.onclick=()=>{$("final-kind").value=kind;$("final-name").value=row.name;$("final-version").value=row.version;$("final-data").value=JSON.stringify(row.payload,null,2);$("final-data").focus()};if(!["cost","deployment","observation"].includes(kind))item.append(b);
   if(kind==="runbook"){const execute=el("button","Request runbook execution");execute.onclick=()=>{overview();$("action").value="operations.runbook.execute";$("params").value=JSON.stringify({name:row.name,version:row.version,digest:row.digest},null,2)};item.append(execute);const queue=el("button","Request durable workflow");queue.onclick=()=>{overview();$("action").value="workflow.queue";$("params").value=JSON.stringify({name:row.name,version:row.version,digest:row.digest,timeout_seconds:300},null,2)};item.append(queue)}
   if(kind==="template"){const field=el("input","");field.placeholder="Registered service name";field.setAttribute("aria-label","Registered service name");const download=el("button","Generate scaffold ZIP");download.onclick=safe(async()=>{const response=await fetch("/api/v1/enterprise/operations/scaffold/"+encodeURIComponent(row.name)+"/"+row.version+"/"+encodeURIComponent(field.value),{headers:{"Authorization":"Bearer "+token},cache:"no-store"});if(!response.ok)throw Error("Scaffold rejected");const url=URL.createObjectURL(await response.blob());const link=el("a","");link.href=url;link.download=field.value+".zip";document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)});item.append(field,download)}

  }
  if(kind==="finding"){const history=el("button","Verify remediation history");history.onclick=safe(async()=>{const active=token;const result=await api("/operations/finding/"+encodeURIComponent(row.name)+"/history");if(active===token)item.append(el("pre",JSON.stringify(result,null,2)))});item.append(history)}
  if(kind==="slo"||kind==="incident"){const probe=el("button",kind==="slo"?"Calculate observed SLO":"Investigate observed symptoms");probe.onclick=safe(async()=>{const path=kind==="slo"?"/operations/slo-report/"+encodeURIComponent(row.name):"/operations/incident/"+encodeURIComponent(row.name)+"/context";const result=await api(path);item.append(el("pre",JSON.stringify(result,null,2)))});item.append(probe)}
  if(kind==="environment"&&["operator","admin"].includes(identity.role)){
   const profilesForEnvironment=kube.filter(p=>p.namespace===row.payload.environment);
   if(profilesForEnvironment.length){const select=el("select","");for(const p of profilesForEnvironment){const opt=el("option",p.name);opt.value=p.name;select.append(opt)}const compare=el("button","Compare observed infrastructure");compare.onclick=safe(async()=>{const active=token;const result=await api("/operations/environment-drift/"+encodeURIComponent(row.name)+"/"+encodeURIComponent(select.value));if(active===token)item.append(el("pre",JSON.stringify(result,null,2)))});item.append(select,compare)}
  }
  $("final-records").append(item);
 }
 $("final-cost").replaceChildren(el("p",cost.source),el("pre",JSON.stringify(cost,null,2)));
}
$("final-refresh").onclick=safe(finalRefresh);$("final-filter").onchange=safe(finalRefresh);$("final-history").onchange=safe(finalRefresh);

$("devops-read").onsubmit=safe(async()=>{const active=token;const id=$("devops-run").value;const result=await api("/operations/devops/"+encodeURIComponent($("devops-profile").value)+"/"+$("devops-kind").value+(id?"?run_id="+encodeURIComponent(id):""));if(active===token)$("devops-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

$("tls-probe").onsubmit=safe(async()=>{const active=token;const result=await api("/operations/tls/"+encodeURIComponent($("tls-profile").value));if(active===token)$("tls-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

$("dora-report").onsubmit=safe(async()=>{const active=token;const start=Date.parse($("dora-start").value)/1000,end=Date.parse($("dora-end").value)/1000;const result=await api("/operations/dora-report?start="+start+"&end="+end);if(active===token)$("dora-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});
$("compliance-export").onclick=safe(async()=>{const active=token;const result=await api("/operations/compliance-evidence");if(active!==token)return;const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:"application/json"}));const link=el("a","");link.href=url;link.download="forge-scoped-evidence.json";document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);$("compliance-result").replaceChildren(el("p","Signed evidence exported; not a compliance certificate."))});

$("kube-read").onsubmit=safe(async()=>{const active=token;const result=await api("/operations/kubernetes/"+encodeURIComponent($("kube-profile").value)+"/"+$("kube-kind").value);if(active===token)$("kube-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

$("engineering-view").onsubmit=safe(async()=>{const active=token;const result=await api("/operations/engineering-workspace/"+encodeURIComponent($("engineering-environment").value));if(active===token)$("engineering-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

$("backup-report").onsubmit=safe(async()=>{const active=token;const result=await api("/infra/backup-report/"+encodeURIComponent($("backup-workspace").value));if(active===token)$("backup-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});
$("predictive-report").onclick=safe(async()=>{const active=token;const result=await api("/operations/predictive/"+encodeURIComponent($("tls-profile").value));if(active===token)$("predictive-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});
$("mapping-report").onclick=safe(async()=>{const active=token;const result=await api("/operations/control-mappings");if(active===token)$("mapping-result").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

async function workflowRefresh(){const active=token;const rows=await api("/operations/workflow-runs");if(active!==token)return;$("workflow-results").replaceChildren();for(const row of rows){const entry=el("div","");entry.className="record";entry.append(el("pre",JSON.stringify(row,null,2)));if(["queued","running"].includes(row.status)){for(const verb of ["advance","cancel"]){if(row.requester!==identity.id&&!(verb==="cancel"&&identity.role==="admin"))continue;const button=el("button",verb);button.onclick=safe(async()=>{await api("/operations/workflow-runs/"+row.id+"/"+verb,"POST");if(token===active)await workflowRefresh()});entry.append(button)}}$("workflow-results").append(entry)}if(!rows.length)$("workflow-results").append(el("p","No workflows queued."))}
$("workflow-refresh").onclick=safe(workflowRefresh);
$("reserve-refresh").onclick=safe(async()=>{const active=token;const rows=await api("/operations/planning-reservations");if(active===token)$("reserve-results").replaceChildren(el("pre",JSON.stringify(rows,null,2)))});
$("graph-refresh").onclick=safe(async()=>{const active=token;const graph=await api("/operations/service-graph");if(active!==token)return;const box=$("graph-results");box.replaceChildren(el("p",graph.scope));for(const node of graph.nodes){const row=el("div","");row.className="record";row.append(el("strong",node.id+" · "+node.owner));for(const edge of graph.edges.filter(e=>e.from===node.id))row.append(el("p","Depends on → "+edge.to+(edge.resolved?"":" (no service metadata)")));box.append(row)}});
$("evidence-list").onclick=safe(async()=>{const active=token;const rows=await api("/operations/evidence-profiles");if(active===token)$("evidence-results").replaceChildren(el("pre",JSON.stringify(rows,null,2)))});
$("evidence-form").onsubmit=safe(async()=>{const active=token;const trace=$("evidence-trace").value;const result=await api("/operations/evidence-report/"+encodeURIComponent($("evidence-profile").value)+(trace?"?trace_id="+encodeURIComponent(trace):""));if(active===token)$("evidence-results").replaceChildren(el("pre",JSON.stringify(result,null,2)))});

// Initialize after all form and navigation handlers are installed.
restoreAccounts();accountOptions();if(selected)chooseAccount(selected);
