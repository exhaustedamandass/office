"""Generate a self-contained pixel-art HTML replay of an audit log.

    python -m office.animation [in=out/audit.jsonl] [out=out/replay.html]

The EXACT raw JSONL lines are embedded as a JS array of strings; the page parses
them for drawing but re-hashes the raw bytes with SHA-256 (Web Crypto) to check
the same hash chain `office/audit.py` builds -- so editing one row turns the
integrity badge red in the browser. The viewer is read-only: it never talks to
the gateway and never changes a run. It only ever renders rows the log contains.

Everything is a pure function of one monotonic clock, so scrubbing/seeking (even
backward) always yields the same scene as playing to that point. State at any
clock is read from a precomputed snapshot plus a bounded replay, so a 10,000-row
log seeks and plays in O(1)-ish work per frame.
"""
import json
import sys
from pathlib import Path


def build(raw_lines: list) -> str:
    """Embed the exact JSONL lines (no trailing newline) as a JS string array."""
    data = json.dumps(raw_lines, separators=(",", ":")).replace("</", "<\\/")
    return TEMPLATE.replace("__RAWLINES__", data)


def read_lines(path: Path) -> list:
    # splitlines() drops the "\n" audit.py appends, leaving the exact bytes it hashed.
    return [ln for ln in path.read_text().splitlines() if ln.strip()]


def main(argv: list) -> None:
    args = dict(a.split("=", 1) for a in argv if "=" in a)
    pos = [a for a in argv if "=" not in a]
    src = Path(args.get("in") or (pos[0] if pos else "out/audit.jsonl"))
    dst = Path(args.get("out") or (pos[1] if len(pos) > 1 else "out/replay.html"))
    raw = read_lines(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(build(raw))
    print(f"{dst}: {len(raw)} rows embedded")


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Agent office — audit replay</title>
<style>
:root{--bg:#1a1c2c;--pane:#0d0f1a;--line:#566c86;--ink:#f4f4f4;--dim:#94b0c2;--ok:#38b764;--no:#b13e53;--ev:#ffcd75}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:13px/1.45 ui-monospace,Menlo,Consolas,monospace}
#wrap{display:flex;gap:10px;padding:10px;align-items:flex-start;flex-wrap:wrap}
#stage{flex:1 1 640px;min-width:360px}
canvas#c{width:100%;image-rendering:pixelated;border:3px solid var(--line);background:#333c57;display:block}
#ctl{display:flex;gap:6px;align-items:center;margin:6px 0;flex-wrap:wrap}
button{background:var(--line);color:var(--ink);border:2px solid var(--ink);font:inherit;padding:2px 9px;cursor:pointer}
button.on{background:var(--ev);color:#1a1c2c}
label{color:var(--dim)}
#scrub{flex:1 1 180px;min-width:120px}
#tlwrap{position:relative;border:3px solid var(--line);border-top:0}
canvas#tl{width:100%;display:block;height:18px;cursor:pointer}
#side{flex:1 1 320px;min-width:280px;max-width:460px}
#badge{padding:8px 10px;border:3px solid var(--line);font-weight:bold;letter-spacing:.3px}
#badge.good{background:#13351f;border-color:var(--ok);color:var(--ok)}
#badge.bad{background:#3a0d16;border-color:var(--no);color:var(--no);animation:blink 1s steps(2) infinite}
@keyframes blink{50%{opacity:.45}}
#counters{display:flex;gap:8px;margin:8px 0}
.count{flex:1;text-align:center;padding:6px;border:3px solid var(--line);background:var(--pane)}
.count b{display:block;font-size:22px}
.count.a b{color:var(--ok)}.count.d b{color:var(--no)}.count.e b{color:var(--ev)}
#feedwrap{border:3px solid var(--line);background:var(--pane);height:210px;overflow:auto}
#feed{list-style:none;margin:0;padding:0}
#feed li{padding:3px 8px;border-bottom:1px solid #22263c;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#feed li:hover{background:#22263c}
#feed li.sel{background:#394778}
#feed li.d{color:var(--no)}#feed li.e{color:var(--ev)}
#sel{margin-top:8px;border:3px solid var(--line);background:var(--pane);padding:8px}
#sel h3{margin:0 0 6px;font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:1px}
#sel dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:2px 10px}
#sel dt{color:var(--dim)}#sel dd{margin:0;word-break:break-word}
#raw{white-space:pre-wrap;word-break:break-all;background:#05060c;padding:6px;margin-top:6px;max-height:120px;overflow:auto;color:var(--dim)}
.legend{color:var(--dim);font-size:11px;margin-top:6px}
</style></head><body>
<div id="wrap">
  <div id="stage">
    <canvas id="c" width="640" height="360"></canvas>
    <div id="ctl">
      <button id="play">play</button>
      <button id="back" title="previous row">&lt;|</button>
      <button id="fwd" title="next row">|&gt;</button>
      <button id="nextden" title="jump to next denial">next denial</button>
      <button id="idle" title="skip idle stretches">skip idle</button>
      <input id="scrub" type="range" min="0" max="10000" value="0">
      <label>speed <span id="spdv">1</span>x <input id="spd" type="range" min="0" max="6" step="1" value="0"></label>
      <button id="load">load log…</button>
      <input id="file" type="file" accept=".jsonl,.json,.log,.txt" style="display:none">
    </div>
    <div id="tlwrap"><canvas id="tl" width="640" height="18"></canvas></div>
    <div class="legend">timeline: <span style="color:var(--no)">▌denial</span> &nbsp; <span style="color:var(--ev)">▌office event</span> &nbsp; <span style="color:var(--ok)">▌allowed</span> &nbsp; — click the timeline or a feed row to inspect.</div>
  </div>
  <div id="side">
    <div id="badge">checking chain…</div>
    <div id="counters">
      <div class="count a">allowed<b id="cA">0</b></div>
      <div class="count d">blocked<b id="cD">0</b></div>
      <div class="count e">events<b id="cE">0</b></div>
    </div>
    <div id="feedwrap"><ul id="feed"></ul></div>
    <div id="sel"><h3>selected event</h3><div id="selbody">Click any row in the feed or the timeline.</div></div>
  </div>
</div>
<script>
"use strict";
// ======================= data & clock model =======================
const EMBEDDED=__RAWLINES__;
const ACTIONS=new Set(["doc:read","mail:send","payment:prepare","payment:approve","msg:send","msg:read"]);
const SLOT=0.9, DUR=1.1;                 // seconds: each row owns [startT(i), startT(i)+DUR)
const clamp=(v,a,b)=>v<a?a:v>b?b:v, lerp=(a,b,t)=>a+(b-a)*t, ease=t=>{t=clamp(t,0,1);return t*t*(3-2*t)};
const startT=i=>i*SLOT;
const PAL=["#b13e53","#3b5dc9","#38b764","#ef7d57","#41a6f6","#5d275d","#257179","#a7f070"];
const hashc=s=>{let h=7;s=String(s);for(let i=0;i<s.length;i++)h=(h*31+s.charCodeAt(i))>>>0;return h;};

// module-level state, (re)built by init()
let RAW=[], R=[], N=0, total=0, SNAP=[], STRIDE=256;
let people=[], agentHome={}, personAgents={}, zones=[], hireZone={}, colorOf={};
let allowPre=[], denyPre=[], evPre=[];

const S=x=>x==null?"":Array.isArray(x)?x.join(","):typeof x==="object"?JSON.stringify(x):String(x);
const isEv=r=>String(r&&r.action).startsWith("event:");
const isTok=r=>r&&(r.action==="/token"||r.action==="/handoff");
const detail=r=>(r&&typeof r.detail==="object"&&r.detail)||{};
const actor=r=>{const c=r&&Array.isArray(r.chain)?r.chain:[];return c.length?S(c[c.length-1]):"";};
const isDenyDecision=r=>r&&r.result==="deny";
const isInteresting=r=>r&&(isEv(r)||r.result==="deny");
const waitKey=r=>(r.person||"")+"|"+S(r.resource);

function addPerson(p){if(p&&!people.includes(p))people.push(p);}
function addZone(z){if(z&&!zones.includes(z))zones.push(z);}
function linkAgent(person,ag){
  if(!ag)return;
  if(person&&!agentHome[ag])agentHome[ag]=person;
  const home=agentHome[ag]||person||ag;
  (personAgents[home]=personAgents[home]||[]);
  if(!personAgents[home].includes(ag))personAgents[home].push(ag);
}

function init(rawLines){
  RAW=rawLines.slice();
  R=[]; for(const ln of RAW){try{R.push(JSON.parse(ln));}catch(e){R.push({action:"<unparseable>",result:"",why:"",chain:["?"]});}}
  N=R.length; total=N?startT(N-1)+DUR:0;
  people=[]; agentHome={}; personAgents={}; zones=[]; hireZone={}; colorOf={};
  // derive people, agents, departments ONLY from the log (never invented)
  R.forEach(r=>{
    const a=r.action, d=detail(r);
    if(a==="event:hire"){addPerson(r.person); if(d.dept){hireZone[r.person]=S(d.dept); addZone(S(d.dept));}}
    else if(a==="event:move"){addPerson(r.person); if(d.dept)addZone(S(d.dept));}
    else if(a==="event:delegate"){addPerson(r.person); linkAgent(r.person,S(d.agent));}
    else if(a==="event:fire"||a==="event:cover"){addPerson(r.person);}
    else if(!isEv(r)){addPerson(r.person); const ag=actor(r); if(ag)linkAgent(r.person,ag); if(!r.person&&ag)addPerson(ag);}
  });
  people.forEach(p=>{colorOf[p]=PAL[hashc(p)%PAL.length];});
  Object.keys(agentHome).forEach(ag=>{colorOf[ag]=colorOf[agentHome[ag]]||PAL[hashc(ag)%PAL.length];});
  if(!zones.length)zones=[""];
  buildSnapshots();
  // prefix counts (a row counts once its window is half over, matching the on-screen tally)
  allowPre=new Int32Array(N+1); denyPre=new Int32Array(N+1); evPre=new Int32Array(N+1);
  for(let i=0;i<N;i++){
    const r=R[i], tool=ACTIONS.has(r.action);
    allowPre[i+1]=allowPre[i]+(tool&&r.result==="allow"?1:0);
    denyPre[i+1]=denyPre[i]+(tool&&r.result==="deny"?1:0);
    evPre[i+1]=evPre[i]+(r.result==="event"?1:0);
  }
  return {N,total};
}

// ------- persistent office state as a pure function of the clock -------
const emptyState=()=>({zone:{},present:{},cover:{},wait:{},pile:{},flowOn:true});
function cloneState(s){return{zone:Object.assign({},s.zone),present:Object.assign({},s.present),
  cover:Object.assign({},s.cover),wait:Object.assign({},s.wait),pile:Object.assign({},s.pile),flowOn:s.flowOn};}
function mailDest(r){return r.present&&r.person?("desk:"+r.person):"inbox";}
function commitRow(s,i){
  const r=R[i], a=r.action, d=detail(r);
  if(a==="event:hire"){s.present[r.person]=1; if(d.dept)s.zone[r.person]=S(d.dept); if(!(r.person in s.zone))s.zone[r.person]=hireZone[r.person]||zones[0];}
  else if(a==="event:fire"){delete s.present[r.person];}
  else if(a==="event:move"){if(d.dept)s.zone[r.person]=S(d.dept);}
  else if(a==="event:cover"){s.cover[r.person]=d.until||1;}
  else if(a==="event:flow"){s.flowOn=d.enabled!==false;}
  else if(a==="event:approval_request"){s.wait[waitKey(r)]=1;}
  else if(a==="/confirm"&&r.result==="allow"){delete s.wait[waitKey(r)];}
  else if(a==="event:mail"){const k=(r.person&&s.present[r.person])?("desk:"+r.person):"inbox"; s.pile[k]=(s.pile[k]||0)+1;}
  else if(a==="event:invoice"){s.pile.inbox=(s.pile.inbox||0)+1;}
}
function buildSnapshots(){
  SNAP=[cloneState(emptyState())];
  const s=emptyState();
  for(let i=0;i<N;i++){commitRow(s,i); if((i+1)%STRIDE===0)SNAP.push(cloneState(s));}
}
function effectTime(i){const a=R[i].action,st=startT(i);
  if(a==="event:approval_request")return st;          // "?" appears when the request starts
  if(a==="/confirm")return st+DUR*0.5;                // the stamp lands mid-window
  return st+DUR;}                                      // everything else commits at window end
const countAt=(t,arr)=>{const cut=clamp(Math.floor((t)/SLOT)+1,0,N);return arr[cut];};
function officeState(clock){
  const startedCut=clamp(Math.floor(clock/SLOT)+1,0,N);
  const fullCut=clamp(Math.floor((clock-DUR)/SLOT)+1,0,N);
  const si=Math.floor(fullCut/STRIDE);
  const s=cloneState(SNAP[si]||emptyState());
  for(let i=si*STRIDE;i<fullCut;i++)commitRow(s,i);
  for(let i=fullCut;i<startedCut;i++)if(effectTime(i)<=clock)commitRow(s,i);
  return s;
}
function countsAt(clock){
  const half=clock-DUR*0.5;
  return {allowed:countAt(half,allowPre),blocked:countAt(half,denyPre),events:countAt(half,evPre)};
}
function activeRows(clock){const out=[];const lo=clamp(Math.floor((clock-DUR)/SLOT),0,N);
  for(let i=lo;i<N;i++){const st=startT(i);if(st>clock)break;if(clock<st+DUR)out.push(i);}return out;}
function currentIdx(clock){return clamp(Math.floor(clock/SLOT),0,N-1);}
function nextDenial(clock){for(let i=0;i<N;i++)if(startT(i)>clock+1e-6&&isDenyDecision(R[i]))return startT(i);return -1;}
function nextInteresting(clock){for(let i=0;i<N;i++)if(startT(i)>clock+1e-6&&isInteresting(R[i]))return startT(i);return Infinity;}

// ======================= chain integrity (same algorithm as audit.py) =======================
async function sha256hexBrowser(line){
  const buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(line));
  return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");
}
// verifyChain re-hashes the EXACT raw lines; sha(line)->hex. Returns {ok, brokenAt}. Pure/injectable for tests.
async function verifyChain(rawLines, sha){
  sha=sha||sha256hexBrowser;
  let prev="0".repeat(64), seq=0;
  for(let i=0;i<rawLines.length;i++){
    let row; try{row=JSON.parse(rawLines[i]);}catch(e){return{ok:false,brokenAt:seq+1};}
    if(row.prev!==prev||row.seq!==seq+1)return{ok:false,brokenAt:(row&&row.seq)||seq+1};
    prev=await sha(rawLines[i]); seq=row.seq;
  }
  return {ok:seq===rawLines.length,brokenAt:-1};
}

// ======================= rendering (browser only; all DOM access guarded) =======================
const cv=typeof document!=="undefined"?document.getElementById("c"):null;
const g=cv?cv.getContext("2d"):null;
const W=640,H=360, DEPT_X=6,DEPT_W=236, GATEX=300, RES_X=360;
const STATIONS={docs:{y:70,n:"documents",c:"#ffcd75"},pay:{y:150,n:"payments",c:"#a7f070"},
  mail:{y:230,n:"mailroom",c:"#73eff7"},inbox:{y:310,n:"inboxes",c:"#f4f4f4"}};
const stationOf=a=>a==="doc:read"||a==="doc"?"docs":String(a).startsWith("payment")?"pay":
  (a==="mail:send")?"mail":(a==="msg:send"||a==="msg:read")?"inbox":null;
const stationPt=k=>({x:RES_X+60,y:STATIONS[k].y});
if(g)g.font="8px monospace";
const rect=(x,y,w,h,c)=>{g.fillStyle=c;g.fillRect(Math.round(x),Math.round(y),Math.round(w),Math.round(h));};
const txt=(t,x,y,c)=>{g.fillStyle=c||"#f4f4f4";g.fillText(String(t),Math.round(x),Math.round(y));};
function tagA(t,x,y,c,a){a=clamp(a==null?1:a,0,1);if(a<=0)return;t=String(t);const w=t.length*5+6;
  g.globalAlpha=a;rect(x-2,y-8,w,11,c);txt(t,x+1,y,"#f4f4f4");g.globalAlpha=1;}
const tag=(t,x,y,c)=>tagA(t,x,y,c,1);
function ring(cx,cy,rad,col,a){a=clamp(a,0,1);if(a<=0)return;const r=Math.max(2,Math.round(rad));
  g.globalAlpha=a;rect(cx-r,cy-r,2*r,2,col);rect(cx-r,cy+r-2,2*r,2,col);rect(cx-r,cy-r,2,2*r,col);rect(cx+r-2,cy-r,2,2*r,col);g.globalAlpha=1;}
function sprite(x,y,col,o){
  o=o||{};x=Math.round(x);y=Math.round(y);
  const a=clamp(o.alpha==null?1:o.alpha,0,1);if(a<=0)return;
  const grey=o.grey,body=grey?"#566c86":col,skin=grey?"#94b0c2":"#ffcd75";
  g.globalAlpha=a;
  rect(x+2,y,6,6,skin);rect(x+2,y,6,2,"#333c57");
  rect(x+(o.face===-1?2:5),y+3,2,1,"#333c57");
  rect(x,y+6,10,8,body);
  const wk=!!o.walk,ph=!!o.phase;
  rect(x+1,y+14,3,wk&&ph?4:3,"#1a1c2c");
  rect(x+6,y+14,3,wk&&!ph?4:3,"#1a1c2c");
  g.globalAlpha=1;
}
function thing(type,x,y,a){
  a=clamp(a,0,1);if(a<=0)return;g.globalAlpha=a;
  if(type==="doc"){rect(x,y,7,9,"#f4f4f4");rect(x+1,y+2,5,1,"#566c86");rect(x+1,y+4,5,1,"#566c86");rect(x+1,y+6,3,1,"#566c86");}
  else if(type==="slip"){rect(x,y,8,6,"#a7f070");rect(x+1,y+2,6,1,"#1a1c2c");}
  else if(type==="coin"){rect(x,y,6,6,"#ffcd75");txt("$",x+1,y+5,"#1a1c2c");}
  else if(type==="badge"){rect(x,y,8,6,"#ffcd75");rect(x+1,y+1,6,1,"#1a1c2c");rect(x+1,y+3,4,1,"#1a1c2c");}
  else{rect(x,y,10,7,"#f4f4f4");rect(x,y,10,1,"#73eff7");rect(x,y,1,7,"#566c86");rect(x+9,y,1,7,"#566c86");
    for(let k=0;k<4;k++){rect(x+1+k,y+1+k,1,1,"#566c86");rect(x+8-k,y+1+k,1,1,"#566c86");}}
  g.globalAlpha=1;
}
function shatter(x,y,p){const a=1-ease(p);if(a<=0)return;g.globalAlpha=a;
  for(let k=0;k<6;k++){const ang=k*1.05, d=4+p*22; rect(x+Math.cos(ang)*d,y+Math.sin(ang)*d,2,2,"#ffcd75");}g.globalAlpha=1;}

// ---- desk layout: pure function of the current zone map (memoized by signature) ----
let _layoutSig="",_layout={};
function layoutFor(zoneMap){
  const sig=people.map(p=>p+":"+(zoneMap[p]||hireZone[p]||zones[0])).join("|");
  if(sig===_layoutSig)return _layout;
  const L={},rows={},zc=Math.max(1,zones.length),zh=(H-40)/zc;
  people.forEach(p=>{
    const zn=zoneMap[p]||hireZone[p]||zones[0];
    const zi=Math.max(0,zones.indexOf(zn));
    const n=rows[zi]=(rows[zi]||0);rows[zi]++;
    const per=Math.max(1,Math.floor((DEPT_W-16)/70));
    L[p]={x:DEPT_X+14+(n%per)*70, y:36+zi*zh+22+Math.floor(n/per)*40};
  });
  _layoutSig=sig;_layout=L;return L;
}
// active move for a person: slide the desk during the window
function activeMove(p,clock){const rows=activeRows(clock);
  for(const i of rows){const r=R[i];if(r.action==="event:move"&&r.person===p)return i;}return -1;}
function deskPos(p,clock,office){
  const base=layoutFor(office.zone)[p]||{x:DEPT_X+20,y:120};
  const mv=activeMove(p,clock);
  if(mv>=0){const r=R[mv],q=ease((clock-startT(mv))/DUR),d=detail(r);
    const z2=Object.assign({},office.zone);if(d.dept)z2[p]=S(d.dept);
    const after=layoutFor(z2)[p]||base;return{x:lerp(base.x,after.x,q),y:lerp(base.y,after.y,q)};}
  return base;
}
function firePing(p,clock){for(const i of activeRows(clock)){const r=R[i];
  if(r.action==="event:fire"&&r.person===p)return clamp((clock-startT(i))/DUR,0,1);}return -1;}

// ---- gate light / barrier from the latest active decision ----
function gateFromActive(clock){
  let out={light:0,p:0,barrier:0}; // light: 1 green, -1 red
  for(const i of activeRows(clock)){const r=R[i];
    if(!(ACTIONS.has(r.action)))continue;
    const p=clamp((clock-startT(i))/DUR,0,1);
    if(r.result==="allow"&&p>0.3)out={light:1,p,barrier:0};
    else if(r.result==="deny"&&p>0.33)out={light:-1,p,barrier:clamp((p-0.33)/0.2,0,1)};
  }
  return out;
}

function drawScene(clock){
  if(!g)return;
  const office=officeState(clock);
  // background
  rect(0,0,W,H,"#333c57");
  rect(0,0,W,28,"#1a1c2c");
  txt("DEPARTMENTS — agents act for people",8,18,"#94b0c2");
  txt("GATEWAY",GATEX-20,18,office.flowOn?"#a7f070":"#ef7d57");
  txt("RESOURCES",RES_X+40,18,"#94b0c2");
  // department rooms
  const zc=Math.max(1,zones.length),zh=(H-40)/zc;
  zones.forEach((z,zi)=>{rect(DEPT_X,36+zi*zh,DEPT_W,zh-6,"#2b2f44");
    rect(DEPT_X,36+zi*zh,DEPT_W,2,"#566c86");
    txt(String(z).toUpperCase()||"—",DEPT_X+6,36+zi*zh+14,"#94b0c2");});
  // gateway wall + door + guard + light + barrier
  rect(GATEX-4,28,8,H-28,"#3a3f5c");
  const gate=gateFromActive(clock);
  const doorY=150, doorH=70;
  rect(GATEX-6,doorY,12,doorH,"#1a1c2c");                 // the single door opening
  const lit=gate.light>0?"#38b764":gate.light<0?"#b13e53":"#566c86";
  rect(GATEX-3,doorY-12,6,8,lit);                          // the light above the door
  if(gate.barrier>0)rect(GATEX-6,doorY,12,doorH*gate.barrier,"#b13e53"); // barrier drops on deny
  sprite(GATEX-22,doorY+26,"#5d275d",{face:1,label:"guard"}); // the guard, always at the one door
  // resources on the right
  for(const k in STATIONS){const s=STATIONS[k],y=s.y;
    rect(RES_X+40,y-14,46,26,"#2b2f44");rect(RES_X+40,y-14,46,3,s.c);
    txt(s.n,RES_X+40,y+22,"#94b0c2");
    if(k==="docs"){rect(RES_X+52,y-8,8,14,"#566c86");rect(RES_X+62,y-8,8,14,"#566c86");}
    else if(k==="pay"){rect(RES_X+54,y-6,18,10,"#73462f");}
    else{rect(RES_X+54,y-6,18,10,"#f4f4f4");rect(RES_X+54,y-6,18,2,s.c);}
  }
  const inPile=office.pile.inbox||0;
  for(let i=0;i<Math.min(inPile,8);i++)rect(RES_X+44+i*4,STATIONS.inbox.y-4,6,5,"#cdd");

  // desks, persons, their idle agents
  const desks={};people.forEach(p=>desks[p]=deskPos(p,clock,office));
  people.forEach(p=>{
    const q=desks[p],absent=!office.present[p],fp=firePing(p,clock);
    const greying=fp>=0?ease(fp):(absent?1:0),grey=greying>0.5;
    rect(q.x-4,q.y+16,50,20,grey?"#566c86":"#73462f");
    rect(q.x-4,q.y+16,50,3,grey?"#94b0c2":"#ab5236");
    rect(q.x+14,q.y+20,12,7,grey?"#333c57":"#41a6f6");
    txt(p,q.x-4,q.y+46,grey?"#566c86":"#f4f4f4");
    const pileDesk=office.pile["desk:"+p]||0;
    for(let i=0;i<Math.min(pileDesk,5);i++)rect(q.x+30+i*4,q.y+10,6,5,"#f4f4f4");
    if(office.cover[p]&&!grey)tag("cover",q.x+8,q.y+58,"#257179");
    if(Object.keys(office.wait).some(w=>w.split("|")[0]===p))tag("?",q.x+6,q.y-6+Math.sin(clock*4)*2,"#ef7d57");
  });

  // active-row animations (bounded window) — the choreography
  const rows=activeRows(clock);
  for(const i of rows)drawActive(i,clock,desks,office);

  // envelopes from the outside (incoming mail/invoice events with no acting agent)
  for(const i of rows){const r=R[i];if(r.action==="event:mail"||r.action==="event:invoice"){
    const p=clamp((clock-startT(i))/DUR,0,1),from={x:GATEX,y:300};
    const to=(r.action==="event:mail"&&desks[r.person])?{x:desks[r.person].x+20,y:desks[r.person].y+6}:stationPt("inbox");
    const t=ease(clamp((p-0.1)/0.75,0,1));thing("env",lerp(from.x,to.x,t),lerp(from.y,to.y,t),p>0.9?1-(p-0.9)/0.1:1);
  }}
}

function standPos(ag,desks){const home=agentHome[ag]||ag;const q=desks[home]||{x:DEPT_X+20,y:120};
  const sibs=personAgents[home]||[ag];const idx=Math.max(0,sibs.indexOf(ag));
  return {x:q.x+8+idx*14,y:q.y};}

function drawActive(i,clock,desks,office){
  const r=R[i],a=r.action,p=clamp((clock-startT(i))/DUR,0,1),d=detail(r);
  const ag=actor(r), col=colorOf[ag]||"#41a6f6", stand=standPos(ag,desks);
  // office events handled by state/piles/desk-sliding; only fire needs an actor leaving + shatter
  if(a==="event:fire"){
    const exit={x:DEPT_X-2,y:H-20};
    (personAgents[r.person]||[]).forEach((a2,k)=>{const s=standPos(a2,desks);
      const pos={x:lerp(s.x,exit.x,ease(p)),y:lerp(s.y,exit.y,ease(p))};
      sprite(pos.x,pos.y,colorOf[a2]||"#b13e53",{alpha:1-ease(p),walk:p<0.95,face:-1,phase:((clock*6|0)%2)===1,label:a2});
      if(p>0.15)shatter(pos.x+5,pos.y-6,clamp((p-0.15)/0.7,0,1));   // badge shatters
    });
    const pq=desks[r.person];if(pq)sprite(lerp(pq.x+18,exit.x,ease(p)),lerp(pq.y,exit.y,ease(p)),colorOf[r.person],{alpha:1-ease(p),walk:p<0.95,face:-1,label:r.person});
    return;
  }
  if(a==="event:hire"&&p>0.2){const q=desks[r.person];if(q)tag("NEW",q.x+6,q.y-6,"#38b764");return;}
  if(a==="event:delegate"){const home=d.agent&&(agentHome[d.agent]||r.person);const q=desks[r.person];
    if(q){const t=ease(p);thing("badge",lerp(q.x+18,q.x+30,t),q.y-4,1);
      tag("scope "+(Array.isArray(d.scope)?d.scope.length:"?")+(d.amount!=null?" $"+d.amount:""),q.x+6,q.y-6,"#257179");}return;}
  if(a==="event:cover"||a==="event:move"||a==="event:flow"||a==="event:approval_request"||a==="/confirm"){
    // flow toggle: shield pulse at the gate
    if(a==="event:flow"){const on=d.enabled!==false;tagA(on?"flow ON":"flow OFF",GATEX-18,120,on?"#38b764":"#ef7d57",1-Math.abs(p-0.5)*1.4);}
    // confirmation: the PERSON walks from desk to the gate and stamps
    if(a==="/confirm"&&r.result==="allow"){const pq=desks[r.person];if(pq){
      const to={x:GATEX-26,y:170},w=walkSeg(pq,to,p);sprite(w.x,w.y-18,colorOf[r.person],{walk:w.moving,face:1,label:r.person});
      if(p>0.6)tag("STAMP",GATEX-20,150,"#38b764");}}
    return;
  }
  if(!ACTIONS.has(a)&&!isTok(r)){ if(p>0.3)tag("…",stand.x+10,stand.y,"#f4f4f4"); return; }
  // token issued: a coloured badge with a countdown
  if(isTok(r)){
    const q=desks[agentHome[ag]]||stand;thing("badge",stand.x+10,stand.y-4,1);
    const left=1-p;rect(stand.x+10,stand.y+4,8*left,2,"#38b764");
    tag(a==="/handoff"?"hand-off":"token",stand.x+10,stand.y-8,"#257179");
    if(a==="/handoff"){ // a smaller badge flies to the receiving agent (last in chain already == ag); show reduced scope
      const giver=(r.chain||[]).length>1?r.chain[r.chain.length-2]:null;
      const gs=giver?standPos(giver,desks):{x:stand.x-20,y:stand.y};
      const t=ease(p);thing("badge",lerp(gs.x,stand.x,t),lerp(gs.y,stand.y,t)-10,1);
      tag("↳"+(Array.isArray(r.resource)?r.resource.length:S(r.resource).length?1:0)+" scope",stand.x+10,stand.y+16,"#257179");
    }
    return;
  }
  // a tool decision: walk desk -> gate -> (allow) resource / (deny) back, with the gate light + bubble
  const st=stationOf(a);
  if(a==="msg:send"){ // a message is an envelope flying between desks
    const toP=S(r.resource),tq=desks[toP]||stationPt("inbox");
    const t=ease(clamp((p-0.15)/0.7,0,1));thing("env",lerp(stand.x,tq.x,t),lerp(stand.y,tq.y,t),p>0.9?1-(p-0.9)/0.1:1);
    sprite(stand.x,stand.y,col,{face:1,label:ag});
    decisionCue(r,p,stand);return;
  }
  const gate={x:GATEX-10,y:185}, target=st?stationPt(st):gate;
  let pos,face=1,walk=false;
  if(r.result==="allow"){
    if(p<0.4){const w=walkSeg(stand,gate,p/0.4);pos=w;walk=w.moving;face=1;}
    else{const w=walkSeg(gate,target,(p-0.4)/0.6);pos=w;walk=w.moving;face=1;}
  }else{ // denied: reach the gate, barrier drops, walk back
    if(p<0.45){const w=walkSeg(stand,gate,p/0.45);pos=w;walk=w.moving;face=1;}
    else{const w=walkSeg(gate,stand,(p-0.5)/0.5);pos=w;walk=w.moving;face=-1;pos.x+=Math.sin(clock*40)*1.5;}
  }
  sprite(pos.x,pos.y,col,{walk:walk,face:face,phase:((clock*6|0)%2)===1,label:ag});
  // carry the artefact to/from the resource on allow
  if(r.result==="allow"&&p>0.4&&st){const t=ease((p-0.4)/0.6);
    const ty=a==="doc:read"?"doc":a==="payment:prepare"?"slip":a==="mail:send"?"env":a==="payment:approve"?"coin":"doc";
    thing(ty,lerp(gate.x,target.x,t)+8,pos.y-10,1);}
  if(d.amount!=null&&p>0.2)tag("$"+d.amount,pos.x+12,pos.y-2,"#257179");
  decisionCue(r,p,pos);
}
function decisionCue(r,p,pos){
  if(r.result==="allow"&&p>0.35){const rp=(p-0.35)/0.6;ring(pos.x+5,pos.y+7,8+rp*8,"#38b764",1-rp);}
  if(r.result==="deny"&&p>0.35){const a=1-ease((p-0.35)/0.65);ring(pos.x+5,pos.y+7,9,"#b13e53",a);
    tagA("blocked: "+S(r.why),clamp(pos.x-10,2,W-5*S(r.why).length-60),pos.y-18,"#b13e53",a);}
}
function walkSeg(from,to,p){const f=ease(clamp(p,0,1));
  return {x:lerp(from.x,to.x,f),y:lerp(from.y,to.y,f),moving:p>0.03&&p<0.97};}

// ---- timeline ----
const tl=typeof document!=="undefined"?document.getElementById("tl"):null;
const tg=tl?tl.getContext("2d"):null;
function drawTimeline(clock){
  if(!tg)return;const w=tl.width,h=tl.height;tg.clearRect(0,0,w,h);tg.fillStyle="#0d0f1a";tg.fillRect(0,0,w,h);
  for(let i=0;i<N;i++){const x=total?startT(i)/total*w:0;const r=R[i];
    let c=null;if(r.result==="deny"&&ACTIONS.has(r.action))c="#b13e53";else if(r.result==="event")c="#ffcd75";else if(r.result==="allow")c="#38b764";
    if(c){tg.fillStyle=c;tg.fillRect(x,r.result==="event"?2:(c==="#b13e53"?0:6),1.5,r.result==="event"?h-4:(c==="#b13e53"?h:6));}}
  const px=total?clock/total*w:0;tg.fillStyle="#f4f4f4";tg.fillRect(px-1,0,2,h);
}

// ======================= UI wiring =======================
const $=id=>typeof document!=="undefined"?document.getElementById(id):null;
let clock=0,playing=false,lastMs=0,scrubbing=false,selected=-1,skipIdle=false,feedHead=-1;
const SPEEDS=[1,2,4,8,16],spdEl=$("spd");
const speed=()=>{const i=spdEl?clamp(+spdEl.value|0,0,SPEEDS.length-1):0;return SPEEDS[i];};
function setPlay(v){playing=v;const b=$("play");if(b)b.textContent=playing?"pause":"play";}
function fmtRow(r,i){
  if(r.result==="event")return "event "+String(r.action).slice(6)+" · "+(r.person||"")+" "+(S(detail(r).dept)||"")+" — "+S(r.why);
  if(isTok(r))return actor(r)+" for "+(r.person||"?")+": "+r.action+" "+S(r.resource);
  const d=detail(r);return actor(r)+" for "+(r.person||"nobody")+": "+r.action+" "+S(r.resource)+(d.amount!=null?" $"+d.amount:"")+" → "+String(r.result).toUpperCase();
}
function rebuildFeed(uptoIdx){
  const feed=$("feed");if(!feed)return;feed.textContent="";
  const start=Math.max(0,uptoIdx-150);
  for(let i=uptoIdx;i>=start;i--){const r=R[i];const li=document.createElement("li");
    li.textContent="#"+(r.seq==null?i+1:r.seq)+" "+fmtRow(r,i);            // textContent: log text is never HTML
    if(r.result==="deny"&&ACTIONS.has(r.action))li.className="d";else if(r.result==="event")li.className="e";
    if(i===selected)li.classList.add("sel");
    li.onclick=()=>selectRow(i,true);
    feed.appendChild(li);}
}
function selectRow(i,seek){
  selected=i;if(seek){setPlay(false);clock=clamp(startT(i)+DUR*0.5,0,total);}
  const r=R[i],d=detail(r);const body=$("selbody");if(!body)return;
  body.textContent="";
  const dl=document.createElement("dl");
  const add=(k,v)=>{const dt=document.createElement("dt");dt.textContent=k;const dd=document.createElement("dd");dd.textContent=S(v)||"—";dl.appendChild(dt);dl.appendChild(dd);};
  add("who (agent)",actor(r)||"—");
  add("for whom",r.person||"unauthenticated");
  add("what",r.action);
  add("resource",r.resource);
  add("amount",d.amount!=null?("$"+d.amount):"—");
  add("result",r.result);
  add("why",r.why);
  body.appendChild(dl);
  const raw=document.createElement("div");raw.id="raw";raw.textContent=RAW[i]||"";  // the raw row, as text
  body.appendChild(raw);
  feedHead=-1; // force feed refresh to update highlight
}
function refreshHUD(clock){
  const c=countsAt(clock);const A=$("cA"),D=$("cD"),E=$("cE");
  if(A)A.textContent=c.allowed;if(D)D.textContent=c.blocked;if(E)E.textContent=c.events;
  const head=clamp(Math.floor(clock/SLOT),0,N-1);
  if(head!==feedHead){feedHead=head;rebuildFeed(head);}
  const sc=$("scrub");if(sc&&!scrubbing)sc.value=total?Math.round(clock/total*10000):0;
}
function loop(ms){
  const dt=(ms-lastMs)/1000;lastMs=ms;
  if(playing){clock+=Math.max(0,dt)*speed();
    if(skipIdle){const cur=R[currentIdx(clock)];const ni=nextInteresting(clock);
      if(ni!==Infinity&&ni-clock>1.8*SLOT&&cur&&!isInteresting(cur))clock=ni-0.6*SLOT;}
    if(clock>=total){clock=total;setPlay(false);}}
  drawScene(clock);drawTimeline(clock);refreshHUD(clock);
  if(typeof requestAnimationFrame!=="undefined")requestAnimationFrame(loop);
}
async function runVerify(rawLines){
  const badge=$("badge");if(badge){badge.className="";badge.textContent="checking chain…";}
  let res;try{res=await verifyChain(rawLines);}catch(e){res={ok:false,brokenAt:-1};}
  if(badge){if(res.ok){badge.className="good";badge.textContent="✓ hash chain verifies — "+rawLines.length+" rows intact";}
    else{badge.className="bad";badge.textContent="✗ CHAIN BROKEN"+(res.brokenAt>0?(" at seq "+res.brokenAt):"")+" — log was altered";}}
}
function load(rawLines){init(rawLines);selected=-1;clock=0;feedHead=-1;setPlay(false);
  const sc=$("scrub");if(sc)sc.value=0;runVerify(rawLines);const sb=$("selbody");if(sb)sb.textContent="Click any row in the feed or the timeline.";}

if(typeof document!=="undefined"){
  const by=$("play");if(by)by.onclick=()=>{if(clock>=total)clock=0;setPlay(!playing);};
  const fwd=$("fwd");if(fwd)fwd.onclick=()=>{setPlay(false);const i=clamp(currentIdx(clock)+1,0,N-1);clock=clamp(startT(i)+DUR*0.5,0,total);};
  const back=$("back");if(back)back.onclick=()=>{setPlay(false);const i=clamp(currentIdx(clock)-1,0,N-1);clock=clamp(startT(i)+DUR*0.5,0,total);};
  const nd=$("nextden");if(nd)nd.onclick=()=>{const t=nextDenial(clock);if(t>=0){setPlay(false);clock=t+DUR*0.5;}};
  const idle=$("idle");if(idle)idle.onclick=()=>{skipIdle=!skipIdle;idle.classList.toggle("on",skipIdle);};
  const sc=$("scrub");if(sc){sc.oninput=e=>{scrubbing=true;setPlay(false);clock=clamp(+e.target.value/10000*total,0,total);};sc.onchange=()=>{scrubbing=false;};}
  if(spdEl)spdEl.oninput=()=>{const v=$("spdv");if(v)v.textContent=speed();};
  const tlc=$("tl");if(tlc)tlc.onclick=e=>{const rct=tlc.getBoundingClientRect();const f=(e.clientX-rct.left)/rct.width;
    setPlay(false);clock=clamp(f*total,0,total);const i=currentIdx(clock);selectRow(i,false);};
  const lb=$("load"),fi=$("file");if(lb&&fi){lb.onclick=()=>fi.click();
    fi.onchange=()=>{const f=fi.files&&fi.files[0];if(!f)return;const rd=new FileReader();
      rd.onload=()=>{const lines=String(rd.result).split("\n").filter(x=>x.trim());load(lines);};rd.readAsText(f);};}
  load(EMBEDDED);
  if(typeof requestAnimationFrame!=="undefined")requestAnimationFrame(loop);
}

// expose pure functions for headless (Node) testing
if(typeof module!=="undefined")module.exports={
  init,officeState,countsAt,verifyChain,activeRows,effectTime,
  startT,SLOT,DUR,get N(){return N;},get total(){return total;},
  seqList:()=>R.map((r,i)=>r.seq==null?i+1:r.seq),
  rawAt:i=>RAW[i],rowAt:i=>R[i]
};
</script></body></html>
"""

if __name__ == "__main__":
    main(sys.argv[1:])
