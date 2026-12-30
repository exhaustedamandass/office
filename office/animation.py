"""Generate a self-contained pixel-art HTML replay of an audit log.

    python -m office.animation [in=out/audit.jsonl] [out=out/animation.html]

The log is embedded as a JS array; the page only replays, never changes a run.
"""
import json
import sys
from pathlib import Path


def build(rows: list) -> str:
    # "</" would end the <script> block early
    data = json.dumps(rows, separators=(",", ":")).replace("</", "<\\/")
    return TEMPLATE.replace("__ROWS__", data)


def main(argv: list[str]) -> None:
    args = dict(a.split("=", 1) for a in argv if "=" in a)
    pos = [a for a in argv if "=" not in a]
    src = Path(args.get("in") or (pos[0] if pos else "out/audit.jsonl"))
    dst = Path(args.get("out") or (pos[1] if len(pos) > 1 else "out/animation.html"))
    rows = [json.loads(line) for line in src.read_text().splitlines() if line.strip()]
    rows.sort(key=lambda r: r.get("seq", 0))
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(build(rows))
    print(f"{dst}: {len(rows)} rows embedded")


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Office replay</title>
<style>
body{margin:0;background:#1a1c2c;color:#f4f4f4;font:13px/1.4 monospace;display:flex;flex-direction:column;align-items:center}
canvas{width:960px;max-width:100%;image-rendering:pixelated;border:4px solid #566c86;margin-top:8px;background:#333c57}
#cap{width:952px;max-width:100%;background:#0d0f1a;border:4px solid #566c86;border-top:0;padding:6px 8px;box-sizing:border-box;min-height:44px}
#tally{color:#94b0c2}.a{color:#38b764}.d{color:#b13e53}.e{color:#ffcd75}
#ctl{width:952px;max-width:100%;display:flex;gap:6px;align-items:center;margin:6px 0}
button{background:#566c86;color:#f4f4f4;border:2px solid #f4f4f4;font:inherit;padding:2px 10px;cursor:pointer;border-radius:0}
#scrub{flex:1}
</style></head><body>
<canvas id="c" width="480" height="300"></canvas>
<div id="cap"></div>
<div id="ctl"><button id="play">play</button><button id="back">&lt;|</button><button id="fwd">|&gt;</button>
<input id="scrub" type="range" min="0" max="1000" value="0">
<label>speed <input id="spd" type="range" min="0.25" max="4" step="0.25" value="1"></label></div>
<script>
const R=__ROWS__;
const N=R.length, STEP=1100;
const S=x=>x==null?'':Array.isArray(x)?x.join(','):typeof x==='object'?JSON.stringify(x):String(x);
const isEv=r=>String(r.action).startsWith('event:');
const isTok=r=>['/token','/handoff','/confirm'].includes(r.action);
const actor=r=>{const c=Array.isArray(r.chain)?r.chain:[];return c.length?S(c[c.length-1]):''};
const detail=r=>(r&&typeof r.detail==='object'&&r.detail)||{};
// ---- people, agents, departments (derived only from the log)
const people=[],agentOf={},dept0={};
const addP=p=>{if(p&&!people.includes(p))people.push(p)};
const hasPay={};
R.forEach(r=>{
  const subj=r.person||(['event:hire','event:fire','event:move'].includes(r.action)?S(r.resource):'');
  addP(subj);
  if(!isEv(r)){const a=actor(r);if(a&&!(a in agentOf))agentOf[a]=r.person||a;if(!r.person)addP(a);}
  if(String(r.action).startsWith('payment')&&r.person)hasPay[r.person]=1;
  const d=detail(r),z=d.dept||d.department||d.zone||d.to;
  if((r.action==='event:hire'||r.action==='event:move')&&z&&subj&&!(subj in dept0)&&r.action==='event:hire')dept0[subj]=S(z);
});
const zoneOf=r=>{const d=detail(r);return S(d.dept||d.department||d.zone||d.to||'')};
people.forEach(p=>{if(!(p in dept0))dept0[p]=hasPay[p]?'finance':'hr'});
const zoneSet=[];
const addZ=z=>{if(z&&!zoneSet.includes(z))zoneSet.push(z)};
people.forEach(p=>addZ(dept0[p]));
R.forEach(r=>{if(r.action==='event:move')addZ(zoneOf(r))});
if(zoneSet.length<2){zoneSet.length=0;}  // one room
const deskKey=a=>agentOf[a]||a;
// ---- state after n rows
function st(n){
  const s={zone:Object.assign({},dept0),fired:{},wait:{},items:{}};
  for(let i=0;i<n;i++){
    const r=R[i],k=r.person||S(r.resource),w=(r.person||'')+'|'+S(r.resource);
    if(r.action==='event:fire')s.fired[k]=1;
    else if(r.action==='event:move'&&zoneOf(r))s.zone[k]=zoneOf(r);
    else if(r.action==='event:approval_request')s.wait[w]=1;
    else if(r.action==='/confirm'&&r.result==='allow')delete s.wait[w];
    else if(r.action==='event:invoice'||r.action==='event:mail')s.items[r.person||'']=(s.items[r.person||'']||0)+1;
  }
  return s;
}
function layout(s){
  const L={},cnt={},W=480,zs=zoneSet.length?zoneSet:[''],zw=W/zs.length;
  people.forEach(p=>{
    const zi=Math.max(0,zs.indexOf(zoneSet.length?s.zone[p]:''));
    const k=cnt[zi]=(cnt[zi]||0);cnt[zi]++;
    const per=Math.max(1,Math.floor((zw-20)/70));
    L[p]={x:zi*zw+30+(k%per)*70,y:110+Math.floor(k/per)*72};
  });
  return L;
}
const SPOTS={shelf:{x:50,y:34,c:'#ffcd75',n:'docs'},tray:{x:180,y:34,c:'#a7f070',n:'payments'},
 outbox:{x:310,y:34,c:'#73eff7',n:'outbox'},inbox:{x:430,y:34,c:'#f4f4f4',n:'inbox'}};
const spotOf=a=>{a=String(a);
  if(a.startsWith('doc'))return 'shelf';if(a.startsWith('payment'))return 'tray';
  if(a==='mail:send'||a==='msg:send')return 'outbox';if(a==='msg:read'||a==='event:mail')return 'inbox';
  if(a==='event:invoice')return 'tray';return null};
const DOOR={x:8,y:285};
const PAL=['#b13e53','#3b5dc9','#38b764','#ef7d57','#41a6f6','#5d275d'];
const hash=s=>[...s].reduce((h,c)=>(h*31+c.charCodeAt(0))>>>0,7);
const cv=document.getElementById('c'),g=cv.getContext('2d');g.font='8px monospace';
const rect=(x,y,w,h,c)=>{g.fillStyle=c;g.fillRect(Math.round(x),Math.round(y),w,h)};
const txt=(t,x,y,c)=>{g.fillStyle=c||'#f4f4f4';g.fillText(t,Math.round(x),Math.round(y))};
const lerp=(a,b,t)=>a+(b-a)*t;
function sprite(x,y,col,grey,label){
  const b=grey?'#566c86':col;
  rect(x+2,y,6,6,grey?'#94b0c2':'#ffcd75');rect(x+2,y,6,2,'#333c57');
  rect(x,y+6,10,8,b);rect(x+1,y+14,3,3,'#1a1c2c');rect(x+6,y+14,3,3,'#1a1c2c');
  if(label)txt(label,x-4,y+26,'#94b0c2');
}
function tag(t,x,y,c){const w=t.length*5+4;rect(x-2,y-8,w,10,c);txt(t,x,y,'#f4f4f4')}
function who(r){return isEv(r)?(r.person||S(r.resource)||'?'):deskKey(actor(r))}
function sentence(r){
  const d=detail(r),amt=d.amount!=null?` ($${d.amount})`:'';
  if(isEv(r))return `EVENT ${String(r.action).slice(6)}: ${r.person||''} ${S(r.resource)}${amt} - ${r.why||''}`;
  return `${actor(r)||'?'} for ${r.person||'nobody'}: ${r.action} ${S(r.resource)}${amt} -> ${String(r.result).toUpperCase()} (${r.why||''})`;
}
let pos=0,playing=false,last=0;
function draw(){
  const a=Math.min(Math.floor(pos),N),p=pos-a,cur=a<N?R[a]:null;
  const A=st(a),B=st(Math.min(a+1,N)),D=p>=.5?B:A;
  const LA=layout(A),LB=layout(B),moving=cur&&cur.action==='event:move';
  const L={};people.forEach(k=>{L[k]=moving&&(cur.person||S(cur.resource))===k?{x:lerp(LA[k].x,LB[k].x,p),y:lerp(LA[k].y,LB[k].y,p)}:LA[k]});
  rect(0,0,480,300,'#333c57');
  for(let y=60;y<300;y+=20)for(let x=0;x<480;x+=20)if((x+y)/20%2)rect(x,y,20,20,'#3b4366');
  rect(0,0,480,60,'#1a1c2c');
  const zs=zoneSet.length?zoneSet:[],zw=480/(zs.length||1);
  zs.forEach((z,i)=>{if(i)rect(i*zw-1,60,2,240,'#f4f4f4');txt(z.toUpperCase(),i*zw+6,76,'#94b0c2')});
  for(const k in SPOTS){const s=SPOTS[k];rect(s.x-14,s.y-6,28,16,'#566c86');rect(s.x-12,s.y-4,24,12,s.c);txt(s.n,s.x-14,s.y+22,'#94b0c2')}
  rect(0,270,16,30,'#5d275d');txt('exit',0,268,'#94b0c2');
  const flashC=cur?({allow:'#38b764',deny:'#b13e53',event:'#ffcd75'}[cur.result]||'#41a6f6'):null;
  const flashOn=cur&&p>.35&&p<.85&&(p*12|0)%2===0;
  const key=cur?who(cur):'',ev=cur&&isEv(cur);
  const byDesk={};Object.keys(agentOf).forEach(ag=>{(byDesk[agentOf[ag]]=byDesk[agentOf[ag]]||[]).push(ag)});
  people.forEach(k=>{
    const q=L[k],gone=!!D.fired[k];
    rect(q.x-4,q.y+18,56,22,gone?'#566c86':'#73462f');rect(q.x-4,q.y+18,56,3,gone?'#94b0c2':'#ab5236');
    rect(q.x+18,q.y+22,14,8,gone?'#333c57':'#41a6f6');
    txt(k,q.x-4,q.y+52,gone?'#566c86':'#f4f4f4');
    if(D.items[k])for(let i=0;i<Math.min(D.items[k],4);i++)rect(q.x+36+i*4,q.y+12,6,5,'#f4f4f4');
    const wt=Object.keys(D.wait).some(w=>w.split('|')[0]===k);
    const ags=byDesk[k]||[k];
    ags.forEach((ag,i)=>{
      if(gone&&!(cur&&cur.action==='event:fire'&&key===k&&p<.5))return;
      let px=q.x+6+i*14,py=q.y;
      const act=cur&&!ev&&actor(cur)===ag;
      const sp=cur&&(act||(ev&&key===k&&i===0))?spotOf(cur.action):null;
      if(cur&&cur.action==='event:fire'&&key===k&&i===0){px=lerp(px,DOOR.x,p*2>1?1:p*2);py=lerp(py,DOOR.y-20,p*2>1?1:p*2)}
      else if(sp&&(act||ev)){const t=SPOTS[sp],f=p<.4?p/.4:p<.7?1:1-(p-.7)/.3;px=lerp(px,t.x-4,f);py=lerp(py,t.y+14,f)}
      sprite(px,py,PAL[hash(ag)%PAL.length],gone,ag===k?'':ag);
      if(wt&&i===0)tag('?',px+2,py-6,'#ef7d57');
      if(act||(ev&&key===k&&i===0)){
        if(flashOn)rect(px-3,py-3,16,24,flashC);
        if(p>.4&&cur.result==='deny')tag('blocked: '+(cur.why||''),Math.min(px,480-5*(cur.why||'').length-60),py-14,'#b13e53');
        const d=detail(cur);
        if(d.amount!=null&&p>.2)tag('$'+d.amount,px+12,py-2,'#257179');
        if(cur.action==='payment:approve'&&cur.result==='allow'&&p>.5){rect(px+4,py-18-p*8,6,6,'#ffcd75');txt('$',px+5,py-12-p*8,'#1a1c2c')}
        if(cur.action==='/confirm'&&cur.result==='allow'&&p>.4)tag('OK',px+2,py-6,'#38b764');
        if((cur.action==='event:invoice'||cur.action==='event:mail')&&p>.3)rect(px+14,py-14-p*10,10,7,'#f4f4f4');
        if(cur.action==='event:hire'&&p>.3)tag('NEW',px,py-8,'#38b764');
        if(cur.action==='event:fire'&&p>.3)tag('fired',px,py-8,'#b13e53');
        if(!SPOTS[sp]&&cur.result!=='event'&&!isTok(cur)&&!String(cur.action).match(/^(doc|msg|mail|payment)/)&&p>.3)txt('...',px+12,py,'#f4f4f4');
      }
    });
  });
  // caption + tally
  const shown=Math.min(a+(p>=.5?1:0),N);let al=0,bl=0,ev2=0;
  for(let i=0;i<shown;i++){const r=R[i];if(r.result==='allow')al++;else if(r.result==='deny')bl++;else ev2++}
  const row=cur||R[N-1];
  document.getElementById('cap').innerHTML=N?`<div>#${row.seq??a+1}/${N} ${esc(sentence(row))}</div><div id="tally"><span class="a">allowed ${al}</span> | <span class="d">blocked ${bl}</span> | <span class="e">events ${ev2}</span></div>`:'empty log';
  document.getElementById('scrub').value=N?pos/N*1000:0;
}
const esc=s=>s.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
function loop(t){
  const dt=t-last;last=t;
  if(playing){pos+=dt/STEP*parseFloat(document.getElementById('spd').value);if(pos>=N){pos=N;playing=false;document.getElementById('play').textContent='play'}}
  draw();requestAnimationFrame(loop);
}
const $=id=>document.getElementById(id);
$('play').onclick=()=>{if(pos>=N)pos=0;playing=!playing;$('play').textContent=playing?'pause':'play'};
$('fwd').onclick=()=>{playing=false;$('play').textContent='play';pos=Math.min(N,Math.floor(pos)+1)};
$('back').onclick=()=>{playing=false;$('play').textContent='play';pos=Math.max(0,Math.ceil(pos)-1)};
$('scrub').oninput=e=>{pos=e.target.value/1000*N};
requestAnimationFrame(loop);
</script></body></html>
"""

if __name__ == "__main__":
    main(sys.argv[1:])
