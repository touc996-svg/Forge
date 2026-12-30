"use strict";
const $ = id => document.getElementById(id);
let token = "", identity = null, registry = null;
const samples = {
  "network.check": {cidrs:["10.0.0.0/24","10.0.1.0/24"]},
  "artifact.digest": {content:"synthetic artifact"},
  "catalog.register": {name:"demo-service",owner:"platform",repository:"https://github.com/example/demo",lifecycle:"experimental"},
  "policy.workload": {run_as_non_root:true,read_only_root:true,allow_privilege_escalation:false,drop_all:true,image:"example@sha256:"+"0".repeat(64)}
};
function el(tag,text){const node=document.createElement(tag);node.textContent=text;return node}
function report(text){$("notice").textContent=text}
async function api(path,method="GET",body){
  const response=await fetch("/api/v1/enterprise"+path,{method,headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body),cache:"no-store"});
  const data=await response.json();
  if(!response.ok)throw Error(typeof data.detail==="string"?data.detail:"Request rejected");
  return data;
}
function safe(fn){return async event=>{event?.preventDefault();try{await fn()}catch(e){report(e.message);if(!identity)alert(e.message)}}}
function reset(){token="";identity=null;registry=null;$("identity").textContent="Signed out";$("workspace").hidden=true;$("signin").hidden=false;$("nav").replaceChildren();$("plans").replaceChildren();$("catalog").replaceChildren();$("audit").replaceChildren();$("feature").replaceChildren();$("token").value="";$("password").value=""}
function overview(){$("heading").textContent="Operations overview";$("operations").hidden=false;$("feature").hidden=true;}
function feature(f){$("heading").textContent=f.name;$("operations").hidden=true;$("feature").hidden=false;$("feature").replaceChildren();for(const c of f.capabilities){const a=el("article","");a.append(el("strong",c.id+" · "+c.name),el("p",c.status.replaceAll("_"," ")),el("small",c.known_limitations));$("feature").append(a)}}
function menu(){const nav=$("nav");nav.replaceChildren();const b=el("button","Operations overview");b.onclick=overview;nav.append(b);for(const domain of registry.domains){const details=el("details","");details.append(el("summary",domain.name));for(const f of domain.features){const btn=el("button",f.name);btn.onclick=()=>feature(f);details.append(btn)}nav.append(details)}}
async function refresh(){
  const [budget,plans,catalog,audit]=await Promise.all([api("/budget"),api("/plans"),api("/catalog"),api("/audit")]);
  $("budget").textContent=budget.limit_cents===null?"No budget approved":budget.committed_cents+" / "+budget.limit_cents+" cents committed (local)";
  $("plans").replaceChildren();
  if(!plans.length)$("plans").append(el("p","No submitted plans."));
  for(const p of plans){const row=el("div","");row.className="record";row.append(el("strong",p.action+" · "+p.status),el("pre",JSON.stringify({id:p.id,digest:p.digest,environment:p.environment,review:p.review,result:p.result},null,2)));
    const actions=[];if(p.status==="pending"&&p.requester!==identity.id&&["approver","admin"].includes(identity.role))actions.push("approve");if(p.status==="approved"&&p.requester===identity.id)actions.push("execute");if(["approved","pending"].includes(p.status)&&(p.requester===identity.id||identity.role==="admin"))actions.push("cancel");
    for(const verb of actions){const b=el("button",verb);b.onclick=safe(async()=>{await api("/plans/"+p.id+"/"+verb,"POST",{digest:p.digest});report("Plan "+verb+" completed");await refresh()});row.append(b)}$("plans").append(row);}
  $("catalog").replaceChildren(el("pre",catalog.length?JSON.stringify(catalog,null,2):"No registered services."));
  $("audit").replaceChildren(el("p",(audit.valid?"HMAC chain verified":"Audit chain integrity failure")+" · "+audit.count+" stored events"),el("pre",JSON.stringify(audit.events,null,2)));
}
$("login").onsubmit=safe(async()=>{token=$("token").value.trim();$("token").value="";try{identity=await api("/me");registry=await api("/registry")}catch(e){reset();throw e}$("signin").hidden=true;$("workspace").hidden=false;$("identity").textContent=identity.name+" · "+identity.role;$("scope").textContent=identity.tenant+" / "+identity.project;$("budgetForm").hidden=identity.role!=="admin";$("proposal").hidden=!["operator","admin"].includes(identity.role);menu();overview();await refresh()});
$("disconnect").onclick=reset;$("reload").onclick=safe(refresh);
$("step").onsubmit=safe(async()=>{const password=$("password").value;$("password").value="";await api("/step-up","POST",{password});report("Step-up verified for five minutes")});
$("budgetForm").onsubmit=safe(async()=>{await api("/budget","PUT",{limit_cents:Number($("limit").value)});report("Budget saved");await refresh()});
$("action").onchange=()=>{$("params").value=JSON.stringify(samples[$("action").value],null,2)};
$("action").onchange();
$("proposal").onsubmit=safe(async()=>{await api("/plans","POST",{environment:$("environment").value,action:$("action").value,parameters:JSON.parse($("params").value)});report("Plan submitted");await refresh()});
