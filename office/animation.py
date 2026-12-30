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
// Palette: GrafxKid's "Sweetie 16" — a tuned 16-colour pixel palette. Every pixel on screen uses only these.
const C={navy:"#1a1c2c",purple:"#5d275d",red:"#b13e53",orange:"#ef7d57",gold:"#ffcd75",
  lime:"#a7f070",green:"#38b764",teal:"#257179",dblue:"#29366f",blue:"#3b5dc9",
  lblue:"#41a6f6",cyan:"#73eff7",white:"#f4f4f4",silver:"#94b0c2",steel:"#566c86",slate:"#333c57"};
const cv=typeof document!=="undefined"?document.getElementById("c"):null;
const g=cv?cv.getContext("2d"):null;
let CTX=g;                                     // drawing primitives target CTX; swapped while baking the background
const W=640,H=360, DEPT_X=6,DEPT_W=236, GATEX=300, RES_X=360, FLOOR_TOP=30;
const STATIONS={docs:{y:72,n:"documents",c:C.gold},pay:{y:150,n:"payments",c:C.lime},
  mail:{y:228,n:"mailroom",c:C.cyan},inbox:{y:306,n:"inboxes",c:C.white}};
const stationOf=a=>a==="doc:read"||a==="doc"?"docs":String(a).startsWith("payment")?"pay":
  (a==="mail:send")?"mail":(a==="msg:send"||a==="msg:read")?"inbox":null;
const stationPt=k=>({x:RES_X+70,y:STATIONS[k].y});
if(g)g.font="8px monospace";

// ---- pixel primitives: draw to CTX at integer positions with a composable global alpha (GA) ----
let GA=1;
function withA(a,fn){a=clamp(a,0,1);if(a<=0)return;const o=GA;GA=o*a;fn();GA=o;}
const rect=(x,y,w,h,c)=>{CTX.globalAlpha=GA;CTX.fillStyle=c;CTX.fillRect(Math.round(x),Math.round(y),Math.round(w),Math.round(h));};
const px1=(x,y,c)=>{CTX.globalAlpha=GA;CTX.fillStyle=c;CTX.fillRect(Math.round(x),Math.round(y),1,1);};
const txt=(t,x,y,c)=>{CTX.globalAlpha=GA;CTX.fillStyle=c||C.white;CTX.fillText(String(t),Math.round(x),Math.round(y));};
// colour ramp: lighten/darken a palette hex by a small step, memoised (no per-frame string alloc after warm-up)
const _shadeMemo={};
function shade(col,d){const k=col+"|"+d;let v=_shadeMemo[k];if(v)return v;
  let n=parseInt(String(col).slice(1),16);if(isNaN(n)){_shadeMemo[k]=col;return col;}
  const r=clamp((n>>16&255)+d,0,255),gg=clamp((n>>8&255)+d,0,255),b=clamp((n&255)+d,0,255);
  v="#"+((1<<24)+(r<<16)+(gg<<8)+b).toString(16).slice(1);_shadeMemo[k]=v;return v;}
function tagA(t,x,y,c,a){t=String(t);if(t.length>24)t=t.slice(0,23)+"\u2026";const w=t.length*5+6;
  x=clamp(Math.round(x),2,Math.max(2,W-w-2));
  withA(a==null?1:a,()=>{rect(x-2,y-9,w,12,shade(c,-48));rect(x-2,y-9,w,1,shade(c,24));
    rect(x-2,y+2,w,1,C.navy);txt(t,x+1,y,C.white);});}
const tag=(t,x,y,c)=>tagA(t,x,y,c,1);
function ring(cx,cy,rad,col,a){const r=Math.max(2,Math.round(rad));
  withA(a,()=>{rect(cx-r,cy-r,2*r,2,col);rect(cx-r,cy+r-2,2*r,2,col);rect(cx-r,cy-r,2,2*r,col);rect(cx+r-2,cy-r,2,2*r,col);});}
function shadow(cx,footY){withA(0.26,()=>{rect(cx-4,footY,8,2,C.navy);rect(cx-3,footY+1,6,1,C.navy);});}

// ---- avatars: human / agent / guard. 4-frame walk, idle breathe+type. Deterministic from `anim` (the clock). ----
const hairFor=p=>[C.navy,C.purple,C.steel,C.dblue][hashc("h"+p)%4];
const skinFor=p=>[C.gold,C.orange,shade(C.gold,-28)][hashc("s"+p)%3];
const WALKCYC=[[-1,2],[0,0],[2,-1],[0,0]];
function drawHuman(x,y,col,o){
  const f=o.face===-1?-1:1,anim=o.anim||0,walking=!!o.walk;
  const hair=o.hair||C.navy,skin=o.skin||C.gold;
  const fr=walking?((anim*8|0)%4):0,bob=walking&&(fr&1)?-1:0,yy=y+bob;
  shadow(x+5,y+17);
  const s=walking?WALKCYC[fr]:[0,0];
  rect(x+2+s[0],yy+13,2,4,C.dblue);rect(x+6+s[1],yy+13,2,4,C.dblue);          // legs
  rect(x+2+s[0],yy+16,2,1,C.navy);rect(x+6+s[1],yy+16,2,1,C.navy);           // shoes
  rect(x+1,yy+6,8,7,col);rect(x+1,yy+6,8,1,shade(col,34));rect(x+1,yy+12,8,1,shade(col,-42)); // shirt
  rect(x+(f>0?8:1),yy+6,1,7,shade(col,-42));                                 // shaded side
  rect(x,yy+7,1,4,col);rect(x+9,yy+7,1,4,col);                               // arms
  const tap=(!walking&&((anim*3+(o.ph||0)|0)&1))?1:0;                        // idle typing twitch
  px1(x,yy+10+tap,skin);px1(x+9,yy+10-tap,skin);                            // hands
  rect(x+2,yy,6,6,skin);rect(x+3,yy+5,3,1,shade(skin,-30));                 // head + chin
  rect(x+2,yy,6,2,hair);px1(x+(f>0?7:1),yy+1,hair);                         // hair
  px1(x+(f>0?6:3),yy+3,C.navy);                                            // eye (faces direction)
}
function drawAgent(x,y,col,o){
  const f=o.face===-1?-1:1,anim=o.anim||0,walking=!!o.walk;
  const fr=walking?((anim*8|0)%4):0,bob=walking&&(fr&1)?-1:0,yy=y+bob;
  shadow(x+5,y+17);
  const s=walking?WALKCYC[fr]:[0,0];
  rect(x+2+s[0],yy+13,2,4,C.steel);rect(x+6+s[1],yy+13,2,4,C.steel);         // treads/legs
  rect(x+1,yy+6,8,7,col);rect(x+1,yy+6,8,1,shade(col,34));rect(x+1,yy+12,8,1,shade(col,-42));
  rect(x+2,yy+8,6,3,shade(col,-58));px1(x+3,yy+9,C.lime);px1(x+5,yy+9,C.lime); // chest panel + LEDs
  rect(x,yy+7,1,4,shade(col,-30));rect(x+9,yy+7,1,4,shade(col,-30));          // arms
  rect(x+2,yy-1,6,6,C.steel);rect(x+2,yy-1,6,1,C.silver);                     // boxy head
  rect(x+3,yy+1,4,2,C.navy);                                                 // visor
  const blink=((anim*1.6+(o.ph||0)|0)%4===0)?0:1;px1(x+(f>0?5:3),yy+1,blink?C.cyan:C.navy); // scanning eye
  rect(x+4,yy-3,1,2,C.silver);px1(x+4,yy-4,C.gold);                          // antenna + tip
}
function drawGuard(x,y,o){
  shadow(x+5,y+17);
  rect(x+3,y+14,2,3,C.navy);rect(x+5,y+14,2,3,C.navy);                       // legs
  rect(x+1,y+6,8,8,C.dblue);rect(x+1,y+6,8,1,shade(C.dblue,40));             // tunic
  rect(x,y+7,1,5,C.dblue);rect(x+9,y+7,1,5,C.dblue);                         // arms
  px1(x+2,y+8,C.gold);px1(x+4,y+8,C.gold);                                   // chest badge
  rect(x+2,y+1,6,5,C.gold);                                                  // face
  rect(x+1,y,8,1,C.navy);rect(x+2,y-1,6,2,C.navy);px1(x+4,y,C.gold);         // peaked cap + badge
  px1(x+3,y+3,C.navy);                                                       // eye toward agents
  const lc=o.scan===1?C.green:o.scan===-1?C.red:C.cyan;                      // scanner glows with the verdict
  rect(x-3,y+9,4,2,C.steel);rect(x-3,y+9,1,2,lc);withA(0.5,()=>rect(x-5,y+8,2,4,lc));
}
function sprite(x,y,col,o){if(!g)return;o=o||{};x=Math.round(x);y=Math.round(y);
  const a=o.alpha==null?1:o.alpha;if(a<=0)return;
  withA(a,()=>{
    if(o.kind==="guard"){drawGuard(x,y,o);return;}
    const grey=o.grey,body=grey?C.steel:(col||C.lblue);
    const oo=grey?Object.assign({},o,{hair:C.steel,skin:C.silver}):o;
    if(o.kind==="agent")drawAgent(x,y,body,oo);else drawHuman(x,y,body,oo);
  });
}
function thing(type,x,y,a){x=Math.round(x);y=Math.round(y);withA(a==null?1:a,()=>{
  if(type==="doc"){rect(x,y,7,9,C.white);rect(x,y,7,1,C.silver);rect(x+1,y+2,5,1,C.steel);rect(x+1,y+4,5,1,C.steel);rect(x+1,y+6,3,1,C.steel);}
  else if(type==="slip"){rect(x,y,8,6,C.lime);rect(x,y,8,1,shade(C.lime,30));rect(x+1,y+2,6,1,C.navy);rect(x+1,y+4,4,1,C.navy);}
  else if(type==="coin"){rect(x+1,y,4,6,C.gold);rect(x,y+1,6,4,C.gold);rect(x,y+1,1,4,shade(C.gold,-55));txt("$",x+1,y+5,C.navy);}
  else if(type==="badge"){rect(x,y,8,6,C.gold);rect(x,y,8,1,shade(C.gold,30));rect(x,y+5,8,1,shade(C.gold,-55));rect(x+1,y+2,6,1,C.navy);}
  else{rect(x,y,10,7,C.white);rect(x,y,10,1,C.cyan);rect(x,y+6,10,1,C.silver);
    for(let k=0;k<4;k++){px1(x+1+k,y+1+k,C.steel);px1(x+8-k,y+1+k,C.steel);}}  // envelope
});}
function shatter(x,y,p){const a=1-ease(p);withA(a,()=>{for(let k=0;k<7;k++){const ang=k*0.9,d=3+p*22;
  rect(x+Math.cos(ang)*d,y+Math.sin(ang)*d,2,2,k&1?C.gold:C.orange);}});}

// ---- static scene baked once to an offscreen canvas, rebuilt only when the zone list changes ----
let _bgSig=null,bgCanvas=null,bgx=null,OV=null;
function tileFloor(x0,y0,x1,y1,base,alt,grout){
  for(let ty=y0;ty<y1;ty+=16)for(let tx=x0;tx<x1;tx+=16){
    const odd=((((tx-x0)/16)|0)+(((ty-y0)/16)|0))&1;
    rect(tx,ty,16,16,odd?alt:base);rect(tx,ty,16,1,grout);rect(tx,ty,1,16,grout);}
}
function plant(x,y){rect(x,y+10,8,5,shade(C.slate,-22));rect(x+1,y+11,6,3,C.teal);     // pot
  rect(x+3,y+4,2,7,shade(C.green,-35));                                                // stem
  rect(x,y,4,6,C.green);rect(x+4,y+1,4,6,C.lime);rect(x+2,y-2,4,5,C.green);}           // foliage
function cooler(x,y){rect(x+2,y,5,5,C.cyan);rect(x+3,y+1,3,3,shade(C.cyan,34));         // bottle
  rect(x,y+5,8,11,C.silver);rect(x,y+5,8,1,C.white);rect(x+2,y+9,4,2,C.dblue);}        // stand + tap
function bakeResources(){
  const bx=RES_X+44;
  let y=STATIONS.docs.y;                                                               // filing cabinet
  rect(bx,y-20,40,40,C.steel);rect(bx,y-20,40,2,C.silver);rect(bx,y-20,2,40,shade(C.steel,30));rect(bx+38,y-20,2,40,shade(C.steel,-42));
  for(let d=0;d<4;d++){const dy=y-18+d*10;rect(bx+3,dy,34,8,shade(C.steel,-18));rect(bx+3,dy,34,1,shade(C.steel,22));rect(bx+15,dy+3,10,2,C.gold);rect(bx+6,dy+2,7,1,C.silver);}
  y=STATIONS.pay.y;                                                                    // safe + cash tray
  rect(bx+2,y-16,36,30,shade(C.steel,-22));rect(bx+2,y-16,36,2,C.silver);
  rect(bx+7,y-12,26,22,C.dblue);rect(bx+7,y-12,26,1,C.blue);
  ring(bx+20,y-1,5,C.silver,1);rect(bx+19,y-2,3,2,C.gold);                            // dial
  rect(bx+6,y+16,10,4,C.lime);rect(bx+18,y+16,12,4,C.gold);txt("$",bx+21,y+20,C.navy); // tray
  y=STATIONS.mail.y;                                                                   // pigeonhole mailboxes
  rect(bx,y-16,40,30,shade(C.slate,-16));rect(bx,y-16,40,1,C.steel);
  for(let r=0;r<2;r++)for(let col=0;col<3;col++){const cx=bx+2+col*13,cy=y-14+r*14;
    rect(cx,cy,12,12,C.navy);rect(cx,cy,12,1,C.steel);if((r+col)&1)rect(cx+2,cy+3,8,5,C.white);}
  y=STATIONS.inbox.y;                                                                  // stacked trays
  for(let t=0;t<3;t++){const ty=y-14+t*10;rect(bx+2,ty,36,8,C.steel);rect(bx+2,ty,36,1,C.silver);
    rect(bx+2,ty+7,36,1,shade(C.steel,-42));rect(bx+2,ty,2,8,shade(C.steel,-30));}
  for(const k in STATIONS){const sN=STATIONS[k],w=sN.n.length*5+8;                     // nameplates
    rect(bx-2,sN.y+22,w,11,C.dblue);rect(bx-2,sN.y+22,w,1,sN.c);txt(sN.n,bx+1,sN.y+30,C.white);}
}
function bakeBackground(){
  tileFloor(DEPT_X,FLOOR_TOP,DEPT_X+DEPT_W+8,H,C.slate,shade(C.slate,-11),shade(C.slate,-22)); // carpet
  tileFloor(242,FLOOR_TOP,306,H,shade(C.slate,10),shade(C.slate,2),shade(C.slate,-14));        // corridor
  tileFloor(306,FLOOR_TOP,W,H,C.navy,shade(C.navy,16),shade(C.navy,-8));                        // vault floor
  const zc=Math.max(1,zones.length),zh=(H-40)/zc;
  withA(0.06,()=>{for(let zi=0;zi<zc;zi++)rect(DEPT_X+30,40+zi*zh,130,46,C.gold);});            // warm ceiling-lamp pools
  rect(0,0,W,FLOOR_TOP-2,C.navy);rect(0,0,W,1,shade(C.navy,22));rect(0,FLOOR_TOP-2,W,2,C.dblue);// top wall
  txt("DEPARTMENTS \u2014 agents act for people",8,11,C.silver);
  txt("\u00b7 GATEWAY \u00b7",GATEX-28,11,C.gold);txt("RESOURCES",RES_X+70,11,C.silver);
  zones.forEach((z,zi)=>{const top=36+zi*zh;
    rect(DEPT_X,top-2,DEPT_W,2,C.steel);rect(DEPT_X,top-2,2,zh-4,shade(C.slate,-26));          // room trim
    const nm=(String(z).toUpperCase()||"\u2014"),pw=Math.min(DEPT_W-8,nm.length*6+10);
    rect(DEPT_X+4,top+2,pw,12,C.dblue);rect(DEPT_X+4,top+2,pw,1,C.blue);txt(nm,DEPT_X+8,top+11,C.cyan);
    plant(DEPT_X+DEPT_W-20,top+zh-34);cooler(DEPT_X+DEPT_W-42,top+zh-36);});
  // gateway wall + door frame + light housing + guard booth (the one and only path)
  rect(GATEX-5,FLOOR_TOP-2,10,H,C.dblue);rect(GATEX-5,FLOOR_TOP-2,2,H,shade(C.dblue,30));rect(GATEX+3,FLOOR_TOP-2,2,H,shade(C.dblue,-42));
  for(let yy=FLOOR_TOP+6;yy<H;yy+=12)rect(GATEX-5,yy,10,1,shade(C.dblue,-30));                  // brick courses
  const doorY=150,doorH=74;rect(GATEX-5,doorY,10,doorH,C.navy);                                 // dark doorway
  rect(GATEX-7,doorY-6,14,6,C.steel);rect(GATEX-7,doorY,2,doorH,C.steel);rect(GATEX+5,doorY,2,doorH,C.steel);
  rect(GATEX-4,doorY-16,8,8,C.slate);                                                           // light housing
  rect(GATEX-30,doorY+36,22,10,shade(C.slate,-6));rect(GATEX-30,doorY+36,22,1,C.steel);         // guard booth
  bakeResources();
}
function ensureBG(){if(!g)return;const sig=zones.join("\u241f")+"|"+W+"x"+H;
  if(sig===_bgSig&&bgCanvas)return;_bgSig=sig;
  bgCanvas=document.createElement("canvas");bgCanvas.width=W;bgCanvas.height=H;bgx=bgCanvas.getContext("2d");
  const sc=CTX,ga=GA;CTX=bgx;GA=1;bgx.font="8px monospace";bakeBackground();CTX=sc;GA=ga;}
function ensureOverlay(){if(OV||!g)return;OV=document.createElement("canvas");OV.width=W;OV.height=H;
  const ox=OV.getContext("2d");ox.fillStyle=C.navy;                                             // stepped vignette for depth
  for(let i=0;i<11;i++){ox.globalAlpha=0.05;ox.fillRect(i,i,W-2*i,2);ox.fillRect(i,H-i-2,W-2*i,2);ox.fillRect(i,i,2,H-2*i);ox.fillRect(W-i-2,i,2,H-2*i);}}
function drawDesk(q,p,grey,office){
  const wood=grey?C.steel:shade(C.orange,-62),hi=grey?C.silver:C.orange;
  rect(q.x-4,q.y+14,52,4,hi);rect(q.x-4,q.y+18,52,16,wood);rect(q.x-4,q.y+18,52,1,shade(wood,-30)); // surface + body
  rect(q.x-2,q.y+34,3,5,shade(wood,-40));rect(q.x+45,q.y+34,3,5,shade(wood,-40));                   // legs
  const scr=grey?C.steel:C.lblue;                                                                   // monitor
  rect(q.x+30,q.y+2,14,11,C.navy);rect(q.x+31,q.y+3,12,8,scr);rect(q.x+31,q.y+3,12,1,shade(scr,30));
  rect(q.x+36,q.y+13,2,2,C.steel);rect(q.x+33,q.y+15,8,1,C.steel);
  rect(q.x+4,q.y+16,16,3,grey?C.steel:C.silver);                                                    // keyboard
  const pileDesk=office.pile["desk:"+p]||0;
  for(let i=0;i<Math.min(pileDesk,5);i++)rect(q.x+2,q.y+13-i*2,8,i===0?3:1,C.white);                // paper pile
  const nm=String(p),w=Math.min(50,nm.length*5+6);                                                  // nameplate (log text as fillText only)
  rect(q.x-4,q.y+40,w,10,grey?shade(C.steel,-20):C.dblue);rect(q.x-4,q.y+40,w,1,grey?C.steel:C.blue);
  txt(nm.length>9?nm.slice(0,9):nm,q.x-1,q.y+48,grey?C.silver:C.white);
}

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
  ensureBG();ensureOverlay();
  CTX=g;GA=1;
  if(bgCanvas)g.drawImage(bgCanvas,0,0);else rect(0,0,W,H,C.slate);
  // gateway dynamics: light lens, striped barrier, flow-defence shield, the guard
  const gate=gateFromActive(clock),doorY=150;
  const lit=gate.light>0?C.green:gate.light<0?C.red:C.steel;
  rect(GATEX-3,doorY-14,6,5,lit);withA(gate.light?0.55:0.18,()=>rect(GATEX-5,doorY-16,10,9,lit)); // lamp + glow
  if(gate.barrier>0){const bh=74*gate.barrier;for(let b=0;b<bh;b+=6)rect(GATEX-5,doorY+b,10,4,((b/6)&1)?C.red:C.gold);}
  const sh=office.flowOn?C.green:C.orange;                                   // flow-defence shield badge atop the wall
  rect(GATEX-4,FLOOR_TOP+2,8,9,sh);rect(GATEX-3,FLOOR_TOP+3,6,5,shade(sh,30));rect(GATEX-2,FLOOR_TOP+6,4,4,sh);
  sprite(GATEX-24,doorY+30,null,{kind:"guard",scan:gate.light});

  const desks={};people.forEach(p=>{desks[p]=deskPos(p,clock,office);});
  const rows=activeRows(clock);
  // who is up and about this frame (so we don't also draw them seated/idle)
  const busyAg={},busyP={};
  for(const i of rows){const r=R[i];
    if(r.action==="event:fire"){busyP[r.person]=1;(personAgents[r.person]||[]).forEach(a=>{busyAg[a]=1;});}
    else if(r.action==="/confirm"&&r.result==="allow")busyP[r.person]=1;
    else{const ag=actor(r);if(ag)busyAg[ag]=1;}}
  // desks, the people seated at them, and their idle agents standing alongside
  people.forEach(p=>{const q=desks[p];if(!q)return;
    const absent=!office.present[p],fp=firePing(p,clock);
    const grey=(fp>=0?ease(fp):(absent?1:0))>0.5;
    if(!absent&&!busyP[p])sprite(q.x+13,q.y-2,colorOf[p],{kind:"human",face:1,anim:clock,ph:hashc(p)%6,grey:grey,hair:hairFor(p),skin:skinFor(p)});
    drawDesk(q,p,grey,office);
    (personAgents[p]||[]).forEach((ag,k)=>{if(busyAg[ag]||absent)return;const st=standPos(ag,desks);
      sprite(st.x,st.y,colorOf[ag],{kind:"agent",face:1,anim:clock+k*0.3,ph:hashc(ag)%6,grey:grey});});
    if(office.cover[p]&&!grey)tag("covered",q.x+6,q.y+58,C.teal);
    if(Object.keys(office.wait).some(w=>w.split("|")[0]===p))tag("?",q.x+16,q.y-8+Math.sin(clock*4)*2,C.orange);
  });

  // active-row animations (bounded window) — the choreography
  for(const i of rows)drawActive(i,clock,desks,office);

  // envelopes from the outside (incoming mail/invoice events with no acting agent)
  for(const i of rows){const r=R[i];if(r.action==="event:mail"||r.action==="event:invoice"){
    const p=clamp((clock-startT(i))/DUR,0,1),from={x:GATEX,y:300};
    const to=(r.action==="event:mail"&&desks[r.person])?{x:desks[r.person].x+20,y:desks[r.person].y+6}:stationPt("inbox");
    const t=ease(clamp((p-0.1)/0.75,0,1));thing("env",lerp(from.x,to.x,t),lerp(from.y,to.y,t),p>0.9?1-(p-0.9)/0.1:1);
  }}
  // inbox pile grows on top of the (static) trays
  const inPile=office.pile.inbox||0;
  for(let i=0;i<Math.min(inPile,10);i++)thing("doc",RES_X+46+(i%5)*6,STATIONS.inbox.y-13-(i<5?0:3),1);
  if(OV)g.drawImage(OV,0,0);                         // vignette/light on top for depth
}

function standPos(ag,desks){const home=agentHome[ag]||ag;const q=desks[home]||{x:DEPT_X+20,y:120};
  const sibs=personAgents[home]||[ag];const idx=Math.max(0,sibs.indexOf(ag));
  return {x:q.x+44+idx*12,y:q.y+16};}   // agents stand in the aisle to the right of their person's desk

function drawActive(i,clock,desks,office){
  const r=R[i],a=r.action,p=clamp((clock-startT(i))/DUR,0,1),d=detail(r);
  const ag=actor(r), col=colorOf[ag]||C.lblue, stand=standPos(ag,desks);
  // office events handled by state/piles/desk-sliding; only fire needs actors leaving + shatter
  if(a==="event:fire"){
    const exit={x:DEPT_X-6,y:H-22};
    (personAgents[r.person]||[]).forEach((a2)=>{const s=standPos(a2,desks);
      const pos={x:lerp(s.x,exit.x,ease(p)),y:lerp(s.y,exit.y,ease(p))};
      sprite(pos.x,pos.y,colorOf[a2]||C.red,{kind:"agent",alpha:1-ease(p),walk:p<0.95,face:-1,anim:clock});
      if(p>0.12)shatter(pos.x+5,pos.y-4,clamp((p-0.12)/0.75,0,1));   // badge shatters
    });
    const pq=desks[r.person];if(pq)sprite(lerp(pq.x+13,exit.x,ease(p)),lerp(pq.y-2,exit.y,ease(p)),colorOf[r.person],{kind:"human",alpha:1-ease(p),walk:p<0.95,face:-1,anim:clock});
    return;
  }
  if(a==="event:hire"&&p>0.15){const q=desks[r.person];if(q)tag("hired",q.x+6,q.y-8,C.green);return;}
  if(a==="event:delegate"){const q=desks[r.person];
    if(q){const t=ease(p);thing("badge",lerp(q.x+16,q.x+30,t),q.y+2,1);
      tag("delegate scope "+(Array.isArray(d.scope)?d.scope.length:"?")+(d.amount!=null?" $"+d.amount:""),q.x+6,q.y-8,C.teal);}return;}
  if(a==="event:flow"){const on=d.enabled!==false;tagA(on?"flow defence ON":"flow defence OFF",GATEX-42,132,on?C.green:C.orange,1-Math.abs(p-0.5)*1.4);return;}
  if(a==="event:move"||a==="event:cover"||a==="event:approval_request")return; // shown via desk slide / tags
  if(a==="/confirm"){
    if(r.result==="allow"){const pq=desks[r.person];if(pq){
      const to={x:GATEX-32,y:184},w=walkSeg({x:pq.x+13,y:pq.y+18},to,p);
      sprite(w.x,w.y-18,colorOf[r.person],{kind:"human",walk:w.moving,face:1,anim:clock});
      if(p>0.6)tag("STAMP",GATEX-42,152,C.green);}}
    return;
  }
  if(!ACTIONS.has(a)&&!isTok(r)){ if(p>0.3)tag("\u2026",stand.x+10,stand.y,C.white); return; }
  // token issued: a coloured badge with a countdown, held by the agent
  if(isTok(r)){
    thing("badge",stand.x+2,stand.y-6,1);
    const left=1-p;rect(stand.x+2,stand.y+2,8*left,2,C.green);
    tag(a==="/handoff"?"hand-off":"token",stand.x+2,stand.y-10,C.teal);
    if(a==="/handoff"){ // a smaller badge flies from the giver to the receiving agent; show reduced scope
      const giver=(r.chain||[]).length>1?r.chain[r.chain.length-2]:null;
      const gs=giver?standPos(giver,desks):{x:stand.x-20,y:stand.y};
      const t=ease(p);thing("badge",lerp(gs.x,stand.x+2,t),lerp(gs.y,stand.y,t)-10,1);
      tag("\u21b3"+(Array.isArray(r.resource)?r.resource.length:(S(r.resource).length?1:0))+" scope",stand.x+2,stand.y+14,C.teal);
    }
    sprite(stand.x,stand.y,col,{kind:"agent",face:1,anim:clock});
    return;
  }
  // a tool decision: walk desk -> gate -> (allow) resource / (deny) back, with the gate light + bubble
  const st=stationOf(a);
  if(a==="msg:send"){ // a message is an envelope flying between desks
    const toP=S(r.resource),tq=desks[toP]||stationPt("inbox");
    const t=ease(clamp((p-0.15)/0.7,0,1));thing("env",lerp(stand.x,tq.x,t),lerp(stand.y,tq.y,t),p>0.9?1-(p-0.9)/0.1:1);
    sprite(stand.x,stand.y,col,{kind:"agent",face:1,anim:clock});
    decisionCue(r,p,stand);return;
  }
  const gate={x:GATEX-14,y:184}, target=st?stationPt(st):gate;
  let pos,face=1,walk=false;
  if(r.result==="allow"){
    if(p<0.4){const w=walkSeg(stand,gate,p/0.4);pos=w;walk=w.moving;face=1;}
    else{const w=walkSeg(gate,target,(p-0.4)/0.6);pos=w;walk=w.moving;face=1;}
  }else{ // denied: reach the gate, barrier drops, walk back
    if(p<0.45){const w=walkSeg(stand,gate,p/0.45);pos=w;walk=w.moving;face=1;}
    else{const w=walkSeg(gate,stand,(p-0.5)/0.5);pos=w;walk=w.moving;face=-1;pos.x+=Math.sin(clock*40)*1.5;}
  }
  sprite(pos.x,pos.y,col,{kind:"agent",walk:walk,face:face,anim:clock});
  // carry the artefact to/from the resource on allow
  if(r.result==="allow"&&p>0.4&&st){const t=ease((p-0.4)/0.6);
    const ty=a==="doc:read"?"doc":a==="payment:prepare"?"slip":a==="mail:send"?"env":a==="payment:approve"?"coin":"doc";
    thing(ty,lerp(gate.x,target.x,t)+8,pos.y-10,1);}
  if(d.amount!=null&&p>0.2)tag("$"+d.amount,pos.x+12,pos.y-2,C.teal);
  decisionCue(r,p,pos);
}
function decisionCue(r,p,pos){
  if(r.result==="allow"&&p>0.35){const rp=(p-0.35)/0.6;ring(pos.x+5,pos.y+7,8+rp*8,C.green,1-rp);}
  if(r.result==="deny"&&p>0.35){const a=1-ease((p-0.35)/0.65);ring(pos.x+5,pos.y+7,9,C.red,a);
    tagA("blocked: "+S(r.why),pos.x-10,pos.y-18,C.red,a);}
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
