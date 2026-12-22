import { HTML_B64 } from './assets/html.js';
import { ICONS, APPS, SWJS } from './assets/icons.js';
import { LIVE_B64 } from './assets/live.js';
import { LANDING_B64 } from './assets/landing.js';
import { IMGS } from './assets/imgs.js';
const H={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'};
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:H});
const enc=new TextEncoder(),dec=new TextDecoder();
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const ub=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const nz=s=>String(s??'').replace(/[۰-۹]/g,d=>'۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\D/g,'');
const hk=k=>crypto.subtle.importKey('raw',enc.encode(k),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
async function sign(p,sec){const h=b64(enc.encode('{"alg":"HS256"}')),b=b64(enc.encode(JSON.stringify(p)));return h+'.'+b+'.'+b64(await crypto.subtle.sign('HMAC',await hk(sec),enc.encode(h+'.'+b)))}
async function verify(t,sec){try{const[h,b,s]=t.split('.');if(!s||!await crypto.subtle.verify('HMAC',await hk(sec),ub(s),enc.encode(h+'.'+b)))return null;const p=JSON.parse(dec.decode(ub(b)));return p.exp>Date.now()/1000?p:null}catch(e){return null}}
async function hash(pw,salt){const k=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(salt),iterations:20000},k,256))}
let ready=0;
const KX=/^[a-z0-9]{1,12}$/,RO=['role','me','nid','name','ms'],ARRK={stu:'i',tea:'i',cls:'i',sc:'i',hw:'i',ex:'i',dc:'i',stf:'k',rc:'i'},MAPK=['att','tt','as','cd'];
function chunks(j){const o=[];let i=0;while(i<j.length){let e=Math.min(i+300000,j.length);if(e<j.length){const c=j.charCodeAt(e-1);if(c>=55296&&c<56320)e--}o.push(j.slice(i,e));i=e}return o.length?o:['null']}
const wr=(env,sc,k,v)=>{const b=sc+':s:'+k,q=[env.DB.prepare('delete from sm_kv where k>=? and k<?').bind(b+'#',b+'$')];chunks(JSON.stringify(v===undefined?null:v)).forEach((c,i)=>q.push(env.DB.prepare('insert or replace into sm_kv(k,v) values(?,?)').bind(b+(i?'#'+String(i).padStart(3,'0'):''),c)));return q};
const getRaw=async(env,sc)=>{const o={},re=new RegExp('^'+sc.replace(/[^a-z0-9-]/g,'')+':s:([a-z0-9]+)(?:#(\\d+))?$');for(const r of(await env.DB.prepare('select k,v from sm_kv where k>=? and k<? order by k').bind(sc+':s:',sc+':s;').all()).results||[]){const m=re.exec(r.k);if(m)(o[m[1]]=o[m[1]]||[]).push(r.v)}return o};
const getS=async(env,sc)=>{const g=await getRaw(env,sc),o={};for(const k in g)o[k]=JSON.parse(g[k].join(''));return o};
const MSROW=r=>({i:r.i,r:r.r,n:r.n,l:r.l,ai:r.ai,a:r.a,to:r.tv==null?{k:r.tk}:{k:r.tk,v:JSON.parse(r.tv)},x:r.x,t:r.t});
const loadMs=async(env,sc)=>((await env.DB.prepare('select i,t,r,n,l,ai,a,tk,tv,x from sm_msg where sch=? order by t desc limit 2000').bind(sc).all()).results||[]).reverse().map(MSROW);
const MID=/^m[0-9a-f]{9}$/;
const delMsgs=async(env,sc,au,ids)=>{ids=[...new Set((Array.isArray(ids)?ids:[]).map(x=>String(x).slice(0,12)).filter(x=>MID.test(x)))].slice(0,40);if(!ids.length)return[];const all=await loadMs(env,sc);let vis=all;if(au.role!=='adm'){const st=await getKeys(env,sc,['stu','cls','tea','tt']);st.ms=all;vis=msVis(st,au)}const ok=new Set(vis.map(m=>m.i)),del=ids.filter(i=>ok.has(i));if(!del.length)return[];const ph=del.map(()=>'?').join(),now=Date.now();await env.DB.batch([env.DB.prepare('delete from sm_msg where sch=? and i in ('+ph+')').bind(sc,...del),env.DB.prepare('delete from sm_ev where sch=? and u in ('+ph+')').bind(sc,...del.map(i=>'ms:'+i)),env.DB.prepare('delete from sm_ev where sch=? and u in ('+ph+')').bind(sc,...del.map(i=>'msa:ms:'+i)),...del.map(i=>env.DB.prepare('insert into sm_msg_log(sch,i,t,b,r) values(?,?,?,?,?)').bind(sc,i,now,au.nid,au.role))]);return del};
async function getKeys(env,sc,ks){const r=await env.DB.batch(ks.map(k=>env.DB.prepare('select k,v from sm_kv where k>=?1 and k<?2 order by k').bind(sc+':s:'+k,sc+':s:'+k+'$'))),o={};ks.forEach((k,i)=>{const a=(r[i].results||[]).map(x=>x.v);if(a.length)o[k]=JSON.parse(a.join(''))});return o}
async function init(env){if(ready)return;
 try{if(await env.DB.prepare("select 1 from sm_kv where k='sys:rdy1'").first()){ready=1;return}}catch(e){}
 const T=(a)=>env.DB.prepare(a);
 await env.DB.batch([T('create table if not exists sm_users(sch text,nid text,role text,name text,salt text,hash text,sid text,mc integer default 0,primary key(sch,nid))'),T('create table if not exists sm_kv(k text primary key,v text)'),T('create table if not exists sm_ev(id integer primary key autoincrement,t integer,k text,x text,d text,c text,s text,g text,u text,j text,a integer,b text,bn text)'),T('create index if not exists sm_ev_t on sm_ev(t)'),T('create table if not exists sm_schools(id text primary key,code text unique,name text,active integer default 1,def integer default 0,created integer,last integer,ns integer default 0,nt integer default 0)'),T('create table if not exists sm_super(u text primary key,salt text,hash text)')]);
 try{await T('alter table sm_ev add column r text').run()}catch(e){}
 try{await T('alter table sm_ev add column sch text').run()}catch(e){}
 const cols=(await T('pragma table_info(sm_users)').all()).results||[];
 if(!cols.some(c=>c.name==='sch'))await env.DB.batch([T('create table sm_users_n(sch text,nid text,role text,name text,salt text,hash text,sid text,mc integer default 0,primary key(sch,nid))'),T("insert into sm_users_n(sch,nid,role,name,salt,hash,sid,mc) select 'main',nid,role,name,salt,hash,sid,0 from sm_users"),T('drop table sm_users'),T('alter table sm_users_n rename to sm_users')]);
 const lg=await T("select v from sm_kv where k='state'").first();
 if(lg){const o=JSON.parse(lg.v),q=[];for(const[k,v]of Object.entries(o)){if(!KX.test(k)||v===undefined)continue;chunks(JSON.stringify(v)).forEach((c,i)=>q.push(T('insert or ignore into sm_kv(k,v) values(?,?)').bind('s:'+k+(i?'#'+String(i).padStart(3,'0'):''),c)))}q.push(T("delete from sm_kv where k='state'"));await env.DB.batch(q)}
 if(!await T("select 1 from sm_kv where k='sys:mt'").first())await env.DB.batch([T("update sm_kv set k='main:'||k where substr(k,1,2)='s:' or substr(k,1,3)='mb:' or substr(k,1,5)='seen:'"),T("update sm_ev set sch='main' where sch is null"),T("insert or replace into sm_kv(k,v) values('sys:mt','1')")]);
 await T('create index if not exists sm_ev_st on sm_ev(sch,t)').run();
 await env.DB.batch([T('create table if not exists sm_msg(sch text not null,i text not null,t integer not null,r text,n text,l text,ai text,a text,tk text,tv text,x text not null,primary key(sch,i))'),T('create index if not exists sm_msg_t on sm_msg(sch,t)'),T('create table if not exists sm_msg_log(sch text,i text,t integer,b text,r text)'),T('create table if not exists oc_rooms(sch text not null,id text not null,cls text not null,name text,settings text,active integer default 1,created integer,primary key(sch,id))'),T('create unique index if not exists oc_rooms_c on oc_rooms(sch,cls)'),T('create table if not exists oc_sessions(sch text not null,id text not null,room text not null,d text,t0 integer,t1 integer,host text,primary key(sch,id))'),T('create index if not exists oc_sessions_r on oc_sessions(sch,room,t1)'),T('create table if not exists oc_presence(sch text,sid text,nid text,nm text,rl text,t_in integer,t_out integer)'),T('create index if not exists oc_presence_s on oc_presence(sch,sid)'),T('create table if not exists oc_audit(sch text,t integer,b text,ev text,room text,x text)')]);
 await T("insert or ignore into sm_schools(id,code,name,active,def,created) values('main','main','مدرسهٔ اصلی',1,1,?)").bind(Date.now()).run();
 {const mr=await T("select name,ns,nt from sm_schools where id='main'").first();if(mr&&(mr.name==='مدرسهٔ اصلی'||(!mr.ns&&!mr.nt))){const st=await getKeys(env,'main',['set','stu','tea']);await T("update sm_schools set name=?,ns=?,nt=? where id='main'").bind(mr.name==='مدرسهٔ اصلی'&&st.set&&st.set.school?st.set.school:mr.name,(st.stu||[]).length,(st.tea||[]).length).run()}}
 try{await env.DB.prepare("insert or replace into sm_kv(k,v) values('sys:rdy1','1')").run()}catch(e){}
 ready=1}
const token=(env,u)=>sign({nid:u.nid,role:u.role,name:u.name,sid:u.sid||'',sch:u.sch||'main',exp:Math.floor(Date.now()/1000)+7*86400},env.JWT_SECRET);
function view(st,au){const s=(st.stu||[]).find(x=>x.i===au.sid);if(!s)return{stu:[],cls:[],ms:[]};const c=s.c,gr=((st.cls||[]).find(x=>x.i===c)||{}).g,pk=a=>(a||[]).filter(r=>r.c===c),att={};
 for(const[k,v]of Object.entries(st.att||{}))if(v[s.i])att[k]={[s.i]:v[s.i]};
 return{stu:[s],cls:(st.cls||[]).filter(x=>x.i===c),att,sc:pk(st.sc).map(r=>({...r,v:r.v[s.i]!=null?{[s.i]:r.v[s.i]}:{}})),hw:pk(st.hw),ex:pk(st.ex),dc:[],tt:{[c]:(st.tt||{})[c]||{}},as:{[c]:(st.as||{})[c]||{}},tea:(()=>{const tm={};Object.values((st.tt||{})[c]||{}).forEach(x=>[x&&x.a,x&&x.s&&x.b].forEach(p=>{if(p&&p.t)(tm[p.t]=tm[p.t]||new Set()).add(p.c)}));return(st.tea||[]).filter(t=>tm[t.i]).map(t=>({i:t.i,n:t.n,ln:t.ln||'',ti:t.ti||'',k:'',cs:t.cs||[],co:[...tm[t.i]].filter(Boolean)}))})(),force:st.force,rdy:st.rdy,set:st.set,rc:(st.rc||[]).filter(x=>x.final).map(x=>({i:x.i,n:x.n})),cd:Object.fromEntries((st.rc||[]).filter(x=>x.final).map(x=>[x.i,{[s.i]:((st.cd||{})[x.i]||{})[s.i]}])),ms:msVis(st,au)}}

function nmsg(m){if(m.to&&m.ai!==undefined)return m;const h=String(m.h||''),to=m.to||(h==='all'?{k:'all'}:h==='tea'?{k:'tea'}:h[0]==='g'?{k:'g',v:h.slice(1)}:h[0]==='c'?{k:'c',v:[h.slice(1)]}:h[0]==='d'?(m.r==='par'?{k:'m'}:{k:'s',v:[h.slice(1)]}):{k:'all'});return{...m,to,ai:m.ai!==undefined?m.ai:(m.r==='par'&&h[0]==='d'?h.slice(1):m.r==='adm'?'m':'')}}
function msVis(st,au){const ms=(st.ms||[]).map(nmsg);if(au.role==='adm')return ms;const inl=(a,x)=>Array.isArray(a)&&a.includes(x);
 if(au.role==='par'){const s=(st.stu||[]).find(x=>x.i===au.sid);if(!s)return[];const c=s.c,g=((st.cls||[]).find(x=>x.i===c)||{}).g;
  return ms.filter(m=>(m.r==='par'&&m.ai===s.i)||m.to.k==='all'||(m.to.k==='g'&&m.to.v===g)||(m.to.k==='c'&&inl(m.to.v,c))||(m.to.k==='s'&&inl(m.to.v,s.i)))}
 const t=(st.tea||[]).find(x=>x.k===au.nid),cs=Object.keys(mine(st,au)),gs=new Set((st.cls||[]).filter(c=>cs.includes(c.i)).map(c=>c.g));
 return ms.filter(m=>m.a===au.nid||(m.r==='tea'&&!m.a&&m.n===au.name)||(m.r==='adm'&&(m.to.k==='all'||m.to.k==='tea'||(m.to.k==='g'&&gs.has(m.to.v))||(m.to.k==='c'&&(m.to.v||[]).some(c=>cs.includes(c)))))||(m.to.k==='t'&&t&&inl(m.to.v,t.i)))}
function mine(st,au){const t=(st.tea||[]).find(x=>x.k===au.nid),m={};if(!t)return m;for(const[c,tt]of Object.entries(st.tt||{}))for(const x of Object.values(tt||{}))for(const p of[x&&x.a,x&&x.s&&x.b])if(p&&p.t===t.i&&p.c)(m[c]=m[c]||new Set()).add(p.c);return m}
function tview(st,au){const m=mine(st,au),cs=Object.keys(m),okc=r=>cs.includes(r.c),okk=r=>m[r.c]&&m[r.c].has(r.s),att={};for(const[k,v]of Object.entries(st.att||{}))if(cs.includes(k.split('|')[1]))att[k]=v;
 return{cls:(st.cls||[]).filter(c=>cs.includes(c.i)),stu:(st.stu||[]).filter(s=>cs.includes(s.c)).map(s=>({i:s.i,n:s.n,fn:s.fn,ln:s.ln,k:s.k,g:s.g,c:s.c})),tea:(st.tea||[]).map(t=>({i:t.i,n:t.n,k:t.k===au.nid?t.k:''})),att,sc:(st.sc||[]).filter(okk),hw:(st.hw||[]).filter(okk),ex:(st.ex||[]).filter(okk),dc:(st.dc||[]).filter(okc),tt:Object.fromEntries(cs.map(c=>[c,(st.tt||{})[c]||{}])),force:st.force,rdy:st.rdy,set:st.set,ms:msVis(st,au)}}
function tput(cur,body,m){const cs=Object.keys(m),okc=r=>cs.includes(r.c),okk=r=>m[r.c]&&m[r.c].has(r.s),n={...cur},att={};for(const[k,v]of Object.entries(cur.att||{}))if(!cs.includes(k.split('|')[1]))att[k]=v;for(const[k,v]of Object.entries(body.att||{}))if(cs.includes(k.split('|')[1]))att[k]=v;n.att=att;
 for(const[k,f]of[['sc',okk],['hw',okk],['ex',okk],['dc',okc]])n[k]=(cur[k]||[]).filter(r=>!f(r)).concat((body[k]||[]).filter(f));return n}

const D5=['شنبه','یکشنبه','دوشنبه','سه‌شنبه','چهارشنبه'],pd=n=>String(n).replace(/\d/g,d=>'۰۱۲۳۴۵۶۷۸۹'[d]),pr=x=>x&&typeof x==='object'?[x.a,x.s?x.b:null].filter(p=>p&&(p.c||p.t)):[];
const slot=k=>{const[d,p]=k.split('-');return(D5[+d]||'')+' زنگ '+pd(+p+1)};
function genEv(au,O,N,P,M,A){const E=[],by=au.name||'',adm=au.role==='adm',rdy=!!(N.rdy||N.force),cls=N.cls||[],tea=N.tea||[],cnm=c=>(cls.find(x=>x.i===c)||{}).n||c,tn=i=>(tea.find(t=>t.i===i)||{}).n||'',add=e=>E.push({...e,b:au.nid,bn:by,r:au.role});
 const tch=(tt,c,co)=>{const o=new Set();Object.values((tt||{})[c]||{}).forEach(x=>pr(x).forEach(p=>{if(p.t&&(!co||p.c===co))o.add(p.t)}));return[...o]};
 const fm=x=>pr(x).map(p=>(p.c||'؟')+(p.t?' ('+tn(p.t)+')':'')).join(' + ')||'خالی';
 const mst=(x,e)=>add({a:1,k:e.k,x:by+': '+x,d:e.d,u:e.u});
 for(const c of Object.keys(M.tt||{})){const ot=(O.tt||{})[c]||{},nt=(N.tt||{})[c]||{},L=[];for(const k of new Set([...Object.keys(ot),...Object.keys(nt)])){const a=fm(ot[k]),b=fm(nt[k]);if(a!==b)L.push(slot(k)+': از «'+a+'» به «'+b+'»')}
  if(!L.length||!rdy)continue;const g=[...new Set([...tch(O.tt,c),...tch(N.tt,c)])];
  add({k:'برنامه',x:'برنامهٔ هفتگی کلاس '+cnm(c)+' تغییر کرد.',j:L,c:[c],g,u:'tt:'+c});mst('برنامهٔ هفتگی کلاس '+cnm(c)+' را ویرایش کرد.',{k:'برنامه',u:'tta:'+c})}
 if(A.stu&&rdy){const om=new Map((O.stu||[]).map(s=>[s.i,s]));for(const r of A.stu.u||[]){const o=om.get(r.i);if(!o||!o.c||!r.c||o.c===r.c)continue;
  add({k:'کلاس',s:[r.i],c:[r.c],x:'کلاس شما از '+cnm(o.c)+' به '+cnm(r.c)+' تغییر کرد.'});
  const g1=tch(N.tt,o.c),g2=tch(N.tt,r.c);if(g1.length)add({k:'کلاس',g1:0,g:g1,x:r.n+' از کلاس '+cnm(o.c)+' خارج شد.'});if(g2.length)add({k:'کلاس',g:g2,x:r.n+' به کلاس '+cnm(r.c)+' اضافه شد.'});
  mst('جابه‌جایی '+r.n+' از کلاس '+cnm(o.c)+' به '+cnm(r.c),{k:'کلاس'})}}
 if(A.sc){const om=new Map((O.sc||[]).map(r=>[r.i,r]));for(const r of A.sc.u||[]){const o=om.get(r.i),ov=(o&&o.v)||{},ch=Object.keys(r.v||{}).filter(s=>ov[s]!==r.v[s]);if(!ch.length)continue;
  const tl=r.s+' — '+r.t+(r.n?' ('+r.n+')':'');ch.forEach(s=>add({k:'نمره',d:r.d,s:[s],c:[r.c],x:(o?'نمرهٔ اصلاح‌شدهٔ ':'نمرهٔ جدید ')+tl+': '+pd(r.v[s])+' از '+pd(r.m)}));
  mst('نمرات «'+tl+'» کلاس '+cnm(r.c)+' ثبت/ویرایش شد ('+pd(ch.length)+' نمره).',{k:'نمره',d:r.d});
  if(adm){const g=tch(N.tt,r.c,r.s);if(g.length)add({k:'نمره',d:r.d,g,x:'مدیر نمرات «'+tl+'» کلاس '+cnm(r.c)+' را ثبت/ویرایش کرد.'})}}}
 for(const key of Object.keys(M.att||{})){const[date,c,per]=key.split('|'),ov=(O.att||{})[key]||{},nv=(N.att||{})[key]||{},ct={a:0,l:0,e:0,p:0},pt=per&&per!=='d'?' در زنگ '+pd(per):'';
  for(const s of new Set([...Object.keys(ov),...Object.keys(nv)])){const a=ov[s]||'p',b=nv[s]||'p';if(a===b)continue;const ty=b[0],mi=b.split(':')[1],m=mi?pd(mi)+' دقیقه':'';
   const T={a:['غیبت','غیبت'+pt+' ثبت شد.'],l:['تاخیر','تاخیر '+m+pt+' ثبت شد.'],e:['تعجیل','تعجیل '+m+pt+' ثبت شد.'],p:['حضور','وضعیت قبلی'+pt+' اصلاح شد و «حاضر» ثبت گردید.']}[ty];if(!T)continue;add({k:T[0],x:T[1],d:date,s:[s],c:[c]});ct[ty]++}
  if(ct.a+ct.l+ct.e+ct.p){mst('حضور و غیاب کلاس '+cnm(c)+' ثبت/ویرایش شد: '+pd(ct.a)+' غیبت، '+pd(ct.l)+' تاخیر، '+pd(ct.e)+' تعجیل',{k:'غیبت',d:date});
   if(adm){const g=tch(N.tt,c);if(g.length)add({k:'غیبت',d:date,g,x:'مدیر حضور و غیاب کلاس '+cnm(c)+' را ویرایش کرد.'})}}}
 if(A.dc){const od=new Set((O.dc||[]).map(r=>r.i)),sm=new Map((N.stu||[]).map(s=>[s.i,s]));for(const r of A.dc.u||[]){if(od.has(r.i)||r.auto)continue;
  add({k:'انضباطی',d:r.d0,s:[r.s],c:[r.c],x:r.y+': '+r.t+(r.ac?' — اقدام: '+r.ac:'')});const sn=(sm.get(r.s)||{}).n||'';mst(r.y+' برای '+sn+' (کلاس '+cnm(r.c)+') ثبت شد.',{k:'انضباطی',d:r.d0});
  if(adm){const g=tch(N.tt,r.c);if(g.length)add({k:'انضباطی',d:r.d0,g,x:'مدیر برای '+sn+' ('+cnm(r.c)+') '+r.y+' ثبت کرد: '+r.t})}}}
 for(const[kk,ti]of[['hw','تکلیف'],['ex','امتحان']])if(A[kk]){const od=new Set((O[kk]||[]).map(r=>r.i));for(const r of A[kk].u||[]){if(od.has(r.i))continue;
  const tl=r.s+': '+r.t+(kk==='ex'&&r.y?' ('+r.y+')':'')+(r.h?' ساعت '+r.h:'');add({k:ti,d:r.d,c:[r.c],x:tl});mst(ti+' «'+tl+'» برای کلاس '+cnm(r.c)+' ثبت شد.',{k:ti,d:r.d});
  if(adm){const g=tch(N.tt,r.c,r.s);if(g.length)add({k:ti,d:r.d,g,x:'مدیر '+ti+' «'+tl+'» را برای کلاس '+cnm(r.c)+' ثبت کرد.'})}}}
 if(A.rc){const om=new Map((O.rc||[]).map(r=>[r.i,r]));for(const r of A.rc.u||[]){const o=om.get(r.i);if(!r.final||(o&&o.final))continue;const ss=Object.keys(((N.cd||{})[r.i])||{});
  ss.forEach(s=>add({k:'کارنامه',s:[s],x:'کارنامهٔ «'+(r.n||'')+'» صادر شد و در بخش کارنامه قابل مشاهده است.'}));if(ss.length)mst('کارنامهٔ «'+(r.n||'')+'» صادر شد.',{k:'کارنامه'})}}
 return E}
async function saveEv(env,sc,E){const now=Date.now(),q=[],us=[...new Set(E.filter(e=>e.u).map(e=>e.u))].slice(0,60),ex={};
 if(us.length)for(const r of(await env.DB.prepare('select id,u,g,j from sm_ev where sch=? and u in ('+us.map(()=>'?').join()+') and t>? order by t desc').bind(sc,...us,now-18e5).all()).results||[])if(!ex[r.u])ex[r.u]=r;
 const rows=[];for(const e of E.slice(0,400)){const o=e.u&&ex[e.u];
  if(o&&!e.s){let g=null;try{g=JSON.parse(o.g||'null')}catch(_){}const gg=e.g||g?[...new Set([...(g||[]),...(e.g||[])])]:null;let j=[];try{j=JSON.parse(o.j||'[]')}catch(_){}j=[...j,...(e.j||[])].slice(-10);q.push(env.DB.prepare('update sm_ev set t=?,x=?,g=?,j=? where id=?').bind(now,e.x,gg?JSON.stringify(gg):null,j.length?JSON.stringify(j):null,o.id));ex[e.u].used=1;continue}
  rows.push([now,e.k,e.x,e.d||null,e.c?JSON.stringify(e.c):null,e.s?JSON.stringify(e.s):null,e.g?JSON.stringify(e.g):null,e.u||null,e.j?JSON.stringify(e.j):null,e.a?1:0,e.b||'',e.bn||'',e.r||'',sc])}
 for(let i=0;i<rows.length;i+=7){const r=rows.slice(i,i+7);q.push(env.DB.prepare('insert into sm_ev(t,k,x,d,c,s,g,u,j,a,b,bn,r,sch) values '+r.map(()=>'(?,?,?,?,?,?,?,?,?,?,?,?,?,?)').join(',')).bind(...r.flat()))}
 if(Math.random()<.03)q.push(env.DB.prepare('delete from sm_ev where t<?').bind(now-60*864e5));return q}
const pj=s=>{try{return s?JSON.parse(s):null}catch(_){return null}};
const SUF=['نژاد','زاده','پور','فر','نیا','زادگان','آبادی','نسب','منش','پناه','وند','آرا'],PRE=['آل','ابن','بنی','ابو'];
const lnS=(n,ln)=>{if(ln)return ln;const w=String(n||'').replace(/\u200c/g,' ').split(/\s+/).filter(Boolean);if(w.length<2)return w[0]||'';const l=w[w.length-1],p=w[w.length-2];return w.length>2&&(SUF.includes(l)||PRE.includes(p))?p+' '+l:l};
const dTi=O=>O.set&&O.set.sx==='girls'?'سرکارخانم':'جناب آقای',fT=(O,t)=>O.set&&O.set.sx==='girls'?String(t).replace('جناب آقای','سرکارخانم').replace(/^آقای$/,'خانم'):t;
function msgLabel(au,O,h){if(au.role==='adm'){const m=O.set||{};return 'مدیر آموزشگاه '+fT(O,m.mt||dTi(O))+(m.ml||m.mn?' '+(m.ml||lnS(m.mn)):'')}
 if(au.role==='tea'){const t=(O.tea||[]).find(x=>x.k===au.nid);if(!t)return 'دبیر '+(au.name||'');const cl=h[0]==='c'?[h.slice(1)]:h[0]==='d'?[((O.stu||[]).find(s=>s.i===h.slice(1))||{}).c]:Object.keys(O.tt||{}),cs=new Set();
  for(const c of cl)Object.values((O.tt||{})[c]||{}).forEach(x=>pr(x).forEach(p=>{if(p.t===t.i&&p.c)cs.add(p.c)}));const co=(cs.size?[...cs]:(t.cs||[])).slice(0,2).join(' و ');
  return 'دبیر'+(co?' درس '+co:'')+' '+fT(O,t.ti||dTi(O))+' '+lnS(t.n,t.ln)}
 return au.name||'دانش‌آموز'}


async function rubai(env){const day=new Date(Date.now()+12600000).toISOString().slice(0,10),k='rb:'+day,c=await env.DB.prepare('select v from sm_kv where k=?').bind(k).first();if(c){try{return JSON.parse(c.v)}catch(_){}}
 const FB={n:2,ok:0,l:['گر کارِ فلک به عدل سنجیده بُدی','احوالِ فلک جمله پسندیده بُدی','ور عدل بُدی بکارها در گردون','کی خاطرِ اهلِ فضل رنجیده بُدی']},fl=await env.DB.prepare("select v from sm_kv where k='rbf'").first();if(fl&&Date.now()-(+fl.v||0)<600000)return FB;
 let h=0;for(const ch of day)h=(h*31+ch.charCodeAt(0))>>>0;const n=h%174+1;let L=null;
 for(const u of['https://ganjoor.net/khayyam/robaee/sh'+n]){try{const ac=new AbortController(),t=setTimeout(()=>ac.abort(),3500),r=await fetch(u,{signal:ac.signal,headers:{'User-Agent':'Mozilla/5.0'}});clearTimeout(t);if(!r.ok)continue;const x=await r.text(),m=[...x.matchAll(/<div class="m[12]"[^>]*>\s*<p[^>]*>([\s\S]*?)<\/p>/g)].map(q=>q[1].replace(/<[^>]+>/g,'').replace(/&zwnj;/g,'\u200c').replace(/&[a-z#0-9]+;/gi,' ').replace(/\s+/g,' ').trim()).filter(Boolean);if(m.length>=4){L=m.slice(0,4);break}}catch(_){}}
 if(L){const o={n,ok:1,l:L};await env.DB.prepare('insert or replace into sm_kv(k,v) values(?,?)').bind(k,JSON.stringify(o)).run();return o}
 await env.DB.prepare("insert or replace into sm_kv(k,v) values('rbf',?)").bind(String(Date.now())).run();return FB}
const SETUP='<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><body dir=rtl style="font-family:Tahoma;max-width:380px;margin:30px auto;padding:10px"><h3>ساخت حساب مدیر (فقط یک بار)</h3><input id=k placeholder="کلید نصب (SETUP_KEY)" style="width:100%;margin:4px 0;padding:8px"><input id=n placeholder="نام مدیر" style="width:100%;margin:4px 0;padding:8px"><input id=i placeholder="کد ملی مدیر (۱۰ رقم)" style="width:100%;margin:4px 0;padding:8px"><input id=p type=password placeholder="رمز دلخواه (حداقل ۶ حرف)" style="width:100%;margin:4px 0;padding:8px"><button style="padding:10px 20px" onclick="go()">ساخت</button><p id=m></p><script>async function go(){const r=await fetch("/api/setup",{method:"POST",body:JSON.stringify({key:k.value,name:n.value,nid:i.value,password:p.value})});const j=await r.json();m.textContent=j.ok?"انجام شد. حالا به صفحه اصلی سایت بروید و وارد شوید.":j.error}</script>';
let HTML=null;
const SUPER_HTML="<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>مدیر کل — کلاسینو ۲۴</title>\n<style>\n:root{--pr:#4f46e5;--ln:#dbe1ee;--bg:#f5f7fb;--ink:#1d2b3a;--mu:#64748b;--er:#d4483f;--ok:#12805c}\n*{box-sizing:border-box}body{margin:0;font-family:Vazirmatn,Tahoma,sans-serif;background:var(--bg);color:var(--ink);padding:14px}\n.w{max-width:1000px;margin:auto}.card{background:#fff;border:1px solid var(--ln);border-radius:14px;padding:14px;margin:12px 0;box-shadow:0 2px 8px #0001}\nh1{margin:6px 0 0;font-size:22px}h2{margin:0 0 8px;font-size:17px}.mu{color:var(--mu);font-size:13px}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}\ninput,select{padding:9px 10px;border:1px solid var(--ln);border-radius:10px;font:inherit;background:#fff;min-width:0}button{padding:9px 14px;border:1px solid var(--ln);border-radius:10px;background:#fff;font:inherit;cursor:pointer}\nbutton.p{background:var(--pr);color:#fff;border-color:var(--pr)}button.d{color:var(--er);border-color:#f0c4c0}button:disabled{opacity:.5}\ntable{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:8px 6px;border-bottom:1px solid var(--ln);text-align:right;vertical-align:top}th{background:#eef1f8}\n.tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;background:#e7f7ef;color:var(--ok)}.tag.off{background:#fde8e6;color:var(--er)}.tag.def{background:#e0e7ff;color:#3730a3}\n.lk{direction:ltr;text-align:left;font-size:12px;word-break:break-all;color:var(--pr);cursor:pointer}#t{position:fixed;bottom:14px;inset-inline:14px;margin:auto;max-width:520px;background:#1d2b3a;color:#fff;padding:10px 14px;border-radius:12px;display:none;z-index:9}\n.sub{background:#f8faff;border:1px dashed var(--ln);border-radius:10px;padding:8px;margin:6px 0}\n</style></head><body><div class=\"w\" id=\"app\"></div><div id=\"t\"></div>\n<script>\nconst $=s=>document.querySelector(s),E=s=>String(s==null?'':s).replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;'}[c]));\nlet T=localStorage.getItem('tk_sup')||'',SC=[],OPEN='',NOTE='';\nconst toast=(m,e)=>{const t=$('#t');t.textContent=m;t.style.background=e?'#b42318':'#1d2b3a';t.style.display='block';clearTimeout(toast.k);toast.k=setTimeout(()=>t.style.display='none',5000)};\nasync function api(p,o){o=o||{};const r=await fetch('/api'+p,{method:o.method||'GET',cache:'no-store',headers:{'Content-Type':'application/json',Authorization:'Bearer '+T},body:o.body?JSON.stringify(o.body):undefined}).catch(()=>null);if(!r)throw new Error('ارتباط با سرور برقرار نشد.');const j=await r.json().catch(()=>({}));if(!r.ok){const e=new Error(j.error||'خطا ('+r.status+')');e.s=r.status;throw e}return j}\nconst pw=()=>{const a='abcdefghjkmnpqrstuvwxyz23456789';let s='';for(let i=0;i<8;i++)s+=a[Math.floor(Math.random()*a.length)];return s};\nasync function boot(){try{const s=await api('/super/status');if(!s.has)return setup();if(!T)return login();await load()}catch(e){login()}}\nfunction setup(){$('#app').innerHTML=`<h1>🛠 ساخت مدیر کل</h1><div class=\"card\"><p class=\"mu\">این صفحه فقط یک بار برای ساختن حساب «مدیر کل» استفاده می‌شود. «کلید نصب» همان SETUP_KEY است که در Cloudflare ذخیره کرده‌ای.</p><div class=\"row\"><input id=\"k\" placeholder=\"کلید نصب (SETUP_KEY)\" type=\"password\"><input id=\"u\" placeholder=\"نام کاربری مدیر کل (انگلیسی)\"><input id=\"p\" type=\"password\" placeholder=\"رمز (حداقل ۸ حرف)\"><button class=\"p\" onclick=\"doSetup()\">ساخت</button></div></div>`}\nasync function doSetup(){try{await api('/super/setup',{method:'POST',body:{key:$('#k').value,u:$('#u').value.trim(),p:$('#p').value}});toast('حساب مدیر کل ساخته شد؛ وارد شوید.');login()}catch(e){toast(e.message,1)}}\nfunction login(){$('#app').innerHTML=`<h1>🏫 مدیر کل سامانه</h1><div class=\"card\"><div class=\"row\"><input id=\"u\" placeholder=\"نام کاربری\" autocomplete=\"username\"><input id=\"p\" type=\"password\" placeholder=\"رمز\" autocomplete=\"current-password\" onkeydown=\"if(event.key==='Enter')doLogin()\"><button class=\"p\" onclick=\"doLogin()\">ورود</button></div></div>`}\nasync function doLogin(){try{const r=await api('/super/login',{method:'POST',body:{u:$('#u').value.trim(),p:$('#p').value}});T=r.token;localStorage.setItem('tk_sup',T);await load()}catch(e){toast(e.message,1)}}\nfunction out(){T='';localStorage.removeItem('tk_sup');login()}\nasync function load(){try{SC=(await api('/super/schools')).schools;draw()}catch(e){if(e.s===401){out();return}toast(e.message,1)}}\nconst path=(s,r)=>r?'/'+r:'/',link=s=>location.origin;\nfunction copyNote(){navigator.clipboard&&navigator.clipboard.writeText(NOTE).then(()=>toast('کپی شد.'))}\nfunction draw(){const o=location.origin;$('#app').innerHTML=`<div class=\"row\" style=\"justify-content:space-between\"><h1>🏫 مدیر کل سامانه</h1><button onclick=\"out()\">خروج</button></div>\n${NOTE?`<div class=\"card\" style=\"border:2px solid var(--ok)\"><b>✅ اطلاعات ورود برای مدیر مدرسه (همین الان کپی کنید؛ رمز بعداً دیده نمی‌شود)</b><pre style=\"white-space:pre-wrap;direction:rtl;background:#f1f8f4;padding:10px;border-radius:10px\">${E(NOTE)}</pre><div class=\"row\"><button class=\"p\" onclick=\"copyNote()\">📋 کپی</button><button onclick=\"NOTE='';draw()\">بستن</button></div></div>`:''}\n<div class=\"card\"><h2>➕ ساخت مدرسهٔ جدید</h2><div class=\"row\"><input id=\"n\" placeholder=\"نام مدرسه\"><input id=\"c\" placeholder=\"کد مدرسه (حروف انگلیسی کوچک)\" style=\"direction:ltr\"></div><div class=\"row\"><input id=\"f\" placeholder=\"نام مدیر\"><input id=\"l\" placeholder=\"نام خانوادگی مدیر\"><input id=\"i\" placeholder=\"نام کاربری مدیر (کد ملی یا نام انگلیسی)\"><input id=\"w\" value=\"${pw()}\" style=\"direction:ltr;width:120px\" title=\"رمز اولیه\"></div><div class=\"row\"><button class=\"p\" onclick=\"mk()\">ساخت مدرسه</button><span class=\"mu\">رمز اولیه را به مدیر مدرسه بدهید؛ در اولین ورود مجبور به تغییر آن می‌شود.</span></div></div>\n<div class=\"card\"><h2>مدرسه‌ها (${SC.length})</h2>${SC.length?`<div style=\"overflow:auto\"><table><tr><th>مدرسه</th><th>کد / لینک</th><th>دانش‌آموز</th><th>دبیر</th><th>آخرین ورود</th><th>وضعیت</th><th></th></tr>${SC.map(s=>`<tr><td><b>${E(s.name)}</b>${s.def?' <span class=\"tag def\">پیش‌فرض</span>':''}</td><td><div>${E(s.code)}</div><div class=\"lk\" onclick=\"cp('${E(s.code)}')\" title=\"کپی\">${E(link(s))}</div></td><td>${s.ns||0}</td><td>${s.nt||0}</td><td class=\"mu\">${s.last?new Date(s.last).toLocaleDateString('fa-IR')+' '+new Date(s.last).toLocaleTimeString('fa-IR',{hour:'2-digit',minute:'2-digit'}):'—'}</td><td><span class=\"tag ${s.active?'':'off'}\">${s.active?'فعال':'غیرفعال'}</span></td><td><button onclick=\"OPEN=OPEN==='${s.id}'?'':'${s.id}';draw()\">مدیریت</button></td></tr>${OPEN===s.id?`<tr><td colspan=\"7\"><div class=\"sub\"><div class=\"row\"><input id=\"en\" value=\"${E(s.name)}\" placeholder=\"نام\"><input id=\"ec\" value=\"${E(s.code)}\" style=\"direction:ltr\" placeholder=\"کد\"><button onclick=\"upd('${s.id}',{name:$('#en').value,code:$('#ec').value})\">ذخیرهٔ نام/کد</button></div>\n<div class=\"row\"><button onclick=\"upd('${s.id}',{active:${s.active?0:1}})\">${s.active?'⛔ غیرفعال کردن مدرسه':'✅ فعال کردن مدرسه'}</button>${s.def?'':`<button onclick=\"upd('${s.id}',{def:1})\">⭐ مدرسهٔ پیش‌فرض (لینک اصلی سایت)</button>`}<button onclick=\"bk('${s.id}','${E(s.code)}')\">💾 دریافت پشتیبان</button></div>\n<div class=\"row\"><input id=\"rn\" placeholder=\"نام کاربری مدیر (کد ملی یا نام انگلیسی)\"><input id=\"rp\" value=\"${pw()}\" style=\"direction:ltr;width:120px\"><button onclick=\"rs('${s.id}')\">🔑 تعیین/ریست رمز مدیر مدرسه</button></div>\n<div class=\"mu\">لینک‌های برنامه: <span class=\"lk\" onclick=\"cp('${E(s.code)}','manager')\">مدیر</span> · <span class=\"lk\" onclick=\"cp('${E(s.code)}','teacher')\">دبیر</span> · <span class=\"lk\" onclick=\"cp('${E(s.code)}','student')\">دانش‌آموز و اولیا</span> (با زدن، کپی می‌شود)</div>\n${s.def?'':`<div class=\"row\"><input id=\"dc\" placeholder=\"برای حذف، کد مدرسه را بنویسید\" style=\"direction:ltr\"><button class=\"d\" onclick=\"del('${s.id}')\">🗑 حذف کامل مدرسه</button></div>`}</div></td></tr>`:''}`).join('')}</table></div>`:'<p class=\"mu\">هنوز مدرسه‌ای نیست.</p>'}</div>\n<div class=\"card\"><h2>🔐 تغییر رمز مدیر کل</h2><div class=\"row\"><input id=\"op\" type=\"password\" placeholder=\"رمز فعلی\"><input id=\"np\" type=\"password\" placeholder=\"رمز جدید (حداقل ۸ حرف)\"><button onclick=\"chg()\">تغییر</button></div></div>`}\nfunction cp(c,r){const s=SC.find(x=>x.code===c)||{code:c},t=location.origin+path(s,r);navigator.clipboard&&navigator.clipboard.writeText(t).then(()=>toast('کپی شد: '+t))}\nasync function mk(){try{const n=$('#n').value,c=$('#c').value.trim().toLowerCase(),i=$('#i').value,w=$('#w').value;await api('/super/school',{method:'POST',body:{name:n,code:c,mf:$('#f').value,ml:$('#l').value,nid:i,pw:w}});NOTE='مدرسه: '+n+'\\nلینک ورود: '+location.origin+'\\nنام کاربری: '+i+'\\nرمز اولیه: '+w+'\\n(ورود فقط با نام کاربری و رمز؛ در اولین ورود باید رمز را عوض کنید)';await load()}catch(e){toast(e.message,1)}}\nasync function upd(id,b){try{await api('/super/school/update',{method:'POST',body:{id,...b}});toast('ذخیره شد.');await load()}catch(e){toast(e.message,1)}}\nasync function rs(id){try{const s=SC.find(x=>x.id===id)||{},n=$('#rn').value,w=$('#rp').value;await api('/super/school/resetpw',{method:'POST',body:{id,nid:n,pw:w}});NOTE='مدرسه: '+s.name+'\\nلینک ورود: '+location.origin+'\\nرمز جدید مدیر: '+w+(n?'\\nکد ملی مدیر: '+n:'')+'\\n(در اولین ورود باید رمز را عوض کند)';draw()}catch(e){toast(e.message,1)}}\nasync function del(id){try{await api('/super/school/delete',{method:'POST',body:{id,confirm:$('#dc').value.trim()}});toast('مدرسه حذف شد.');OPEN='';await load()}catch(e){toast(e.message,1)}}\nasync function bk(id,c){try{const j=await api('/super/export?id='+encodeURIComponent(id)),b=new Blob([JSON.stringify(j)],{type:'application/json'}),a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='backup-'+c+'-'+new Date().toISOString().slice(0,10)+'.json';a.click();toast('پشتیبان دریافت شد.')}catch(e){toast(e.message,1)}}\nasync function chg(){try{await api('/super/passwd',{method:'POST',body:{old:$('#op').value,pw:$('#np').value}});toast('رمز عوض شد.')}catch(e){toast(e.message,1)}}\nboot();\n</script></body></html>\n";
const RES=['img','enter','api','live','super','setup','sw.js','manager','teacher','student','manifest','icon','favicon.ico','robots.txt','m','about'],ROLES=['manager','teacher','student'],CODE_RX=/^[a-z0-9][a-z0-9-]{1,23}$/;
const jhead={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'};
const IC_LINKS='<link rel="icon" href="/favicon.ico?v=2" sizes="any"><link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png?v=2"><link rel="icon" type="image/png" sizes="16x16" href="/favicon-16.png?v=2"><link rel="icon" type="image/png" sizes="192x192" href="/icon-manager-192.png"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png?v=2"><link rel="shortcut icon" href="/favicon.ico?v=2">';
const addIc=h=>{if(/rel="icon"/.test(h))return h;return h.includes('<head>')?h.replace('<head>','<head>'+IC_LINKS):h.replace(/^<!doctype html>/i,m=>m+IC_LINKS)};
const page=(h,c)=>new Response(addIc(h),{status:c||200,headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin','X-Frame-Options':'DENY'}});
const msgPage=t=>page('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body dir="rtl" style="font-family:sans-serif;padding:40px 20px;text-align:center"><h2>'+t+'</h2><p><a href="/">بازگشت</a></p>',404);
async function schoolOf(env,code){const c=String(code||'').trim().toLowerCase(),r=c?await env.DB.prepare('select id,code,name,active,def from sm_schools where code=?').bind(c).first():await env.DB.prepare('select id,code,name,active,def from sm_schools where def=1').first();if(!r)return{err:'مدرسه‌ای با این کد پیدا نشد.',st:404};if(!r.active)return{err:'این مدرسه غیرفعال شده است؛ با مدیر سامانه تماس بگیرید.',st:403};return r}
export default{async fetch(req,env){const u=new URL(req.url);
 if(u.protocol==='http:'&&u.hostname!=='localhost'&&u.hostname!=='127.0.0.1')return Response.redirect('https://'+u.host+u.pathname+u.search,301);
 if(u.pathname.startsWith('/lib/')){const P={'pdf.js':'pdf.js/3.11.174/pdf.min.js','pdfw.js':'pdf.js/3.11.174/pdf.worker.min.js','xlsx.js':'xlsx/0.18.5/xlsx.full.min.js','mammoth.js':'mammoth/1.6.0/mammoth.browser.min.js','jszip.js':'https://cdn.jsdelivr.net/npm/jszip@3.10.1/dist/jszip.min.js','docx.js':'https://cdn.jsdelivr.net/npm/docx-preview@0.3.2/dist/docx-preview.min.js','h2i.js':'https://cdn.jsdelivr.net/npm/html-to-image@1.11.11/dist/html-to-image.js','exceljs.js':'https://cdn.jsdelivr.net/npm/exceljs@4.4.0/dist/exceljs.min.js'}[u.pathname.slice(5)];if(!P)return new Response('not found',{status:404});
  const r=await fetch(P.startsWith('https:')?P:'https://cdnjs.cloudflare.com/ajax/libs/'+P,{cf:{cacheTtl:2592000,cacheEverything:true}});return new Response(r.body,{status:r.status,headers:{'Content-Type':'application/javascript; charset=utf-8','Cache-Control':r.ok?'public, max-age=2592000':'no-store'}})}
 if(u.pathname.startsWith('/api/oc/ws/'))return ocWs(req,env,u);
 if(u.pathname==='/api/oc/wstest'||u.pathname==='/oc-test')return ocTest(req,env,u);
 if(u.pathname==='/live'||u.pathname.startsWith('/live/'))return LIVE_PAGE(env,u);
 if(u.pathname==='/api/ping')return new Response(JSON.stringify({t:Date.now()}),{headers:jhead});
 const host=u.hostname.toLowerCase(),BD=String(env.BASE_DOMAIN||'').toLowerCase(),sub=BD&&host.endsWith('.'+BD)?host.slice(0,-BD.length-1):'';
 {const mm=/^\/manifest-(manager|teacher|student)\.json$/.exec(u.pathname),m2=/^\/manifest\/([a-z0-9-]+)\/(manager|teacher|student)\.json$/.exec(u.pathname);if(mm||m2){const k=(mm||m2)[mm?1:2],a=APPS[k];let nm='کلاسینو ۲۴ — '+a.n,st='/'+k,id='/'+k;
   if(m2){try{await init(env);const sc=await schoolOf(env,m2[1]);if(sc.err)return new Response('{}',{status:404,headers:jhead});const q=await getKeys(env,sc.id,['set']);nm=((q.set||{}).school||sc.name)+' — '+a.n;st=sub?'/'+k:'/'+sc.code+'/'+k;id=st}catch(e){}}
   return new Response(JSON.stringify({id,name:nm,short_name:a.n.length>10?'دانش‌آموز':a.n,description:'سامانهٔ مدیریت مدرسه',start_url:st,scope:st,display:'standalone',orientation:'portrait',dir:'rtl',lang:'fa',background_color:'#f5f7fb',theme_color:a.t,icons:[192,512].map(z=>({src:'/icon-'+k+'-'+z+'.png',sizes:z+'x'+z,type:'image/png',purpose:'any maskable'}))}),{headers:{'Content-Type':'application/manifest+json; charset=utf-8','Cache-Control':'no-cache'}})}
  const ic=/^\/icon-(manager|teacher|student)-(192|512)\.png$/.exec(u.pathname);if(ic)return new Response(Uint8Array.from(atob(ICONS[ic[1]+'-'+ic[2]]),c=>c.charCodeAt(0)),{headers:{'Content-Type':'image/png','Cache-Control':'public, max-age=86400'}});
  {const fv=/^\/favicon-(16|32|48)\.png$/.exec(u.pathname),B=k=>Uint8Array.from(atob(ICONS[k]),c=>c.charCodeAt(0)),CH='public, max-age=86400';if(fv)return new Response(B('fav-'+fv[1]),{headers:{'Content-Type':'image/png','Cache-Control':CH}});if(u.pathname==='/apple-touch-icon.png'||u.pathname==='/apple-touch-icon-precomposed.png')return new Response(B('apple-180'),{headers:{'Content-Type':'image/png','Cache-Control':CH}});if(u.pathname==='/favicon.ico')return new Response(B('ico'),{headers:{'Content-Type':'image/x-icon','Cache-Control':CH}})}
  if(u.pathname==='/sw.js')return new Response(SWJS,{headers:{'Content-Type':'application/javascript; charset=utf-8','Cache-Control':'no-cache','Service-Worker-Allowed':'/'}})}
 if(u.pathname==='/super'||u.pathname==='/super/')return page(SUPER_HTML);
 if(u.pathname==='/setup')return new Response(SETUP,{headers:{'Content-Type':'text/html; charset=utf-8'}});
 if(!u.pathname.startsWith('/api/')){HTML=HTML||dec.decode(Uint8Array.from(atob(HTML_B64),c=>c.charCodeAt(0)));
  if(u.pathname==='/enter'||u.pathname==='/enter/')return page(HTML);
  {const im=u.pathname.match(/^\/img\/([hs][0-9]|bg)\.webp$/);if(im&&IMGS[im[1]]){IMGB=IMGB||{};IMGE=IMGE||{};const k=im[1];IMGB[k]=IMGB[k]||Uint8Array.from(atob(IMGS[k]),c=>c.charCodeAt(0));if(!IMGE[k]){let h=5381;const z=IMGS[k];for(let i=0;i<z.length;i+=7)h=((h<<5)+h+z.charCodeAt(i))>>>0;IMGE[k]='"'+z.length+'-'+h.toString(36)+'"'}const hd={'content-type':'image/webp','cache-control':'no-cache','etag':IMGE[k]};if(req.headers.get('If-None-Match')===IMGE[k])return new Response(null,{status:304,headers:hd});return new Response(IMGB[k],{headers:hd})}}
  const seg=u.pathname.split('/').filter(Boolean);let code=sub,role='',s0=seg[0]||'';
  if(ROLES.includes(s0))role=s0;else if(s0&&!sub&&!RES.includes(s0)&&CODE_RX.test(s0)){code=s0;role=ROLES.includes(seg[1])?seg[1]:''}
  else if(sub&&ROLES.includes(seg[0]))role=seg[0];
  if(u.pathname==='/about')return page(dec.decode(Uint8Array.from(atob(LANDING_B64),c=>c.charCodeAt(0))));
  if(!code&&!role)return page(dec.decode(Uint8Array.from(atob(LANDING_B64),c=>c.charCodeAt(0))));
  let sc=null;if(code){try{await init(env);sc=await schoolOf(env,code)}catch(e){return msgPage('خطای سرور')}if(sc.err)return msgPage(sc.err)}
  const a=role?APPS[role]:null,mf=role?(code?'/manifest/'+sc.code+'/'+role+'.json':'/manifest-'+role+'.json'):'';
  return page(HTML.replace('<head>','<head>'+(role?'<link rel="manifest" href="'+mf+'"><meta name="theme-color" content="'+a.t+'">':'')+'<script>'+(code?'window.SCH="'+sc.code+'";':'')+(role?'window.APP_ROLE="'+a.r+'"':'')+'</script>'))}
 try{await init(env);return await api(req,env,u.pathname.slice(4),u)}catch(e){return J({error:'خطای سرور: '+e.message},500)}}};

async function superApi(req,env,p,body,au,u0){const Tq=a=>env.DB.prepare(a),post=req.method==='POST',bad=(m,c)=>J({error:m},c||400);
 const sch=async id=>await Tq('select * from sm_schools where id=?').bind(String(id||'')).first();
 if(p==='/super/schools'&&req.method==='GET')return J({schools:(await Tq('select id,code,name,active,def,created,last,ns,nt from sm_schools order by created,id').all()).results||[]});
 if(p==='/super/school'&&post){const name=String(body.name||'').trim().slice(0,80),code=String(body.code||'').trim().toLowerCase(),nid=/^[0-9\u06F0-\u06F9\u0660-\u0669\s]+$/.test(String(body.nid||'').trim())?nz(body.nid):String(body.nid||'').trim().toLowerCase(),pw=String(body.pw||''),mf=String(body.mf||'').trim(),ml=String(body.ml||'').trim();
  if(!name)return bad('نام مدرسه را بنویسید.');if(!CODE_RX.test(code)||RES.includes(code))return bad('کد مدرسه باید ۲ تا ۲۴ حرف انگلیسی کوچک، عدد یا خط‌تیره باشد و نباید رزرو باشد.');
  if(!(nid.length===10||/^[a-z0-9_.-]{3,30}$/.test(String(body.nid||'').trim().toLowerCase())))return bad('نام کاربری مدیر: کد ملی ۱۰ رقمی یا یک نام کاربری انگلیسی (حداقل ۳ حرف) بنویسید.');if(pw.length<6||pw===nid)return bad('رمز اولیه حداقل ۶ حرف و غیر از کد ملی باشد.');
  if(await Tq('select 1 from sm_schools where code=?').bind(code).first())return bad('این کد قبلاً استفاده شده است.',409);
  const id='s'+crypto.randomUUID().replace(/-/g,'').slice(0,10),salt=crypto.randomUUID(),h=await hash(pw,salt),mn=(mf+' '+ml).trim();
  await env.DB.batch([Tq('insert into sm_schools(id,code,name,active,def,created) values(?,?,?,1,0,?)').bind(id,code,name,Date.now()),Tq("insert into sm_users(sch,nid,role,name,salt,hash,sid,mc) values(?,?,'adm',?,?,?,'',1)").bind(id,nid,mn||'مدیر',salt,h),...wr(env,id,'set',{school:name,year:'',sx:'boys',mf,ml,mn})]);return J({ok:1,id})}
 if(p==='/super/school/update'&&post){const id=String(body.id||''),sc=await sch(id);if(!sc)return bad('مدرسه پیدا نشد.',404);const q=[];
  if(body.name!==undefined){const n=String(body.name).trim().slice(0,80);if(!n)return bad('نام خالی است.');q.push(Tq('update sm_schools set name=? where id=?').bind(n,id));const q0=await getKeys(env,id,['set']),st0=q0.set||{};st0.school=n;q.push(...wr(env,id,'set',st0))}
  if(body.code!==undefined){const c=String(body.code).trim().toLowerCase();if(c!==sc.code){if(!CODE_RX.test(c)||RES.includes(c))return bad('کد نامعتبر است.');if(await Tq('select 1 from sm_schools where code=? and id!=?').bind(c,id).first())return bad('این کد قبلاً استفاده شده است.',409);q.push(Tq('update sm_schools set code=? where id=?').bind(c,id))}}
  if(body.active!==undefined){if(!body.active&&sc.def)return bad('مدرسهٔ پیش‌فرض را نمی‌توان غیرفعال کرد؛ ابتدا مدرسهٔ دیگری را پیش‌فرض کنید.');q.push(Tq('update sm_schools set active=? where id=?').bind(body.active?1:0,id))}
  if(body.def){q.push(Tq('update sm_schools set def=0'),Tq('update sm_schools set def=1,active=1 where id=?').bind(id))}
  if(q.length)await env.DB.batch(q);return J({ok:1})}
 if(p==='/super/school/resetpw'&&post){const id=String(body.id||''),sc=await sch(id);if(!sc)return bad('مدرسه پیدا نشد.',404);const nid=nz(body.nid),pw=String(body.pw||'');if(pw.length<6)return bad('رمز حداقل ۶ حرف باشد.');
  const a=await Tq("select nid from sm_users where sch=? and role='adm'").bind(id).first(),salt=crypto.randomUUID(),h=await hash(pw,salt);
  if(nid.length===10&&(!a||a.nid!==nid)){if(pw===nid)return bad('رمز نباید همان کد ملی باشد.');await env.DB.batch([Tq("delete from sm_users where sch=? and role='adm'").bind(id),Tq("insert into sm_users(sch,nid,role,name,salt,hash,sid,mc) values(?,?,'adm','مدیر',?,?,'',1)").bind(id,nid,salt,h)]);return J({ok:1})}
  if(!a)return bad('برای این مدرسه مدیری ثبت نشده است؛ کد ملی مدیر را وارد کنید.');if(pw===a.nid)return bad('رمز نباید همان کد ملی باشد.');
  await Tq('update sm_users set salt=?,hash=?,mc=1 where sch=? and nid=?').bind(salt,h,id,a.nid).run();return J({ok:1})}
 if(p==='/super/school/delete'&&post){const id=String(body.id||''),sc=await sch(id);if(!sc)return bad('مدرسه پیدا نشد.',404);if(sc.def)return bad('مدرسهٔ پیش‌فرض حذف نمی‌شود؛ ابتدا مدرسهٔ دیگری را پیش‌فرض کنید.');if(String(body.confirm||'').trim().toLowerCase()!==sc.code)return bad('کد مدرسه برای تأیید درست نوشته نشده است.');
  await env.DB.batch([Tq('delete from sm_kv where k>=? and k<?').bind(id+':',id+';'),Tq('delete from sm_users where sch=?').bind(id),Tq('delete from sm_ev where sch=?').bind(id),Tq('delete from sm_msg where sch=?').bind(id),Tq('delete from sm_msg_log where sch=?').bind(id),Tq('delete from sm_schools where id=?').bind(id)]);return J({ok:1})}
 if(p==='/super/export'&&req.method==='GET'){const id=u0&&u0.searchParams.get('id'),sc=await sch(id);if(!sc)return bad('مدرسه پیدا نشد.',404);const kv={};for(const r of(await Tq('select k,v from sm_kv where k>=? and k<? order by k').bind(id+':',id+';').all()).results||[])kv[r.k]=r.v;return J({school:sc,kv,users:(await Tq('select nid,role,name,sid from sm_users where sch=?').bind(id).all()).results||[],exported:Date.now()})}
 if(p==='/super/passwd'&&post){const r=await Tq('select * from sm_super where u=?').bind(au.nid).first(),pw=String(body.pw||'');if(!r||await hash(String(body.old||''),r.salt)!==r.hash)return bad('رمز فعلی اشتباه است.',401);if(pw.length<8)return bad('رمز جدید حداقل ۸ حرف باشد.');const salt=crypto.randomUUID();await Tq('update sm_super set salt=?,hash=? where u=?').bind(salt,await hash(pw,salt),au.nid).run();return J({ok:1})}
 return bad('پیدا نشد',404)}
async function api(req,env,p,u0){const body=req.method==='GET'?{}:await req.json().catch(()=>({})),bad=J({error:'نام کاربری یا رمز اشتباه است'},401);
 if(p==='/setup'){if(!env.SETUP_KEY||body.key!==env.SETUP_KEY)return J({error:'کلید نصب اشتباه است'},403);
  if(await env.DB.prepare("select 1 from sm_users where role='adm'").first())return J({error:'مدیر قبلاً ساخته شده است'},409);
  const nid=nz(body.nid),pw=String(body.password||'');if(nid.length!==10||pw.length<6)return J({error:'کد ملی باید ۱۰ رقم و رمز حداقل ۶ حرف باشد'},400);
  const salt=crypto.randomUUID();await env.DB.prepare('insert into sm_users(sch,nid,role,name,salt,hash,sid,mc) values(?,?,?,?,?,?,?,0)').bind('main',nid,'adm',String(body.name||'مدیر'),salt,await hash(pw,salt),'').run();return J({ok:1})}
 if(p==='/login'){const raw0=String(body.nid==null?'':body.nid).trim(),pw=String(body.password||''),hint=String(body.s||'').trim().toLowerCase(),isNum=/^[0-9\u06F0-\u06F9\u0660-\u0669\s]+$/.test(raw0),nid=isNum?nz(raw0):raw0.toLowerCase();
  if(!nid)return bad;
  if(!hint){const sr=await env.DB.prepare('select * from sm_super where u=?').bind(raw0.toLowerCase()).first();if(sr&&await hash(pw,sr.salt)===sr.hash)return J({token:await token(env,{nid:sr.u,role:'sup',name:'مدیر کل',sid:'',sch:'*'}),role:'sup',name:'مدیر کل',must:0})}
  let cand;if(hint){const sc=await schoolOf(env,hint);if(sc.err)return J({error:sc.err},sc.st);cand=[sc]}else cand=(await env.DB.prepare('select id,code,name from sm_schools where active=1 order by def desc,created').all()).results||[];
  if(!cand.length)return bad;
  const pws=[...new Set([pw,nz(pw),pw.trim()])],ids=cand.map(c=>c.id),by={};cand.forEach(c=>by[c.id]=c);
  const ur=(await env.DB.prepare('select * from sm_users where nid=? and sch in ('+ids.map(()=>'?').join()+')').bind(nid,...ids).all()).results||[],hits=[];
  for(const u of ur){let okp=0;if(u.hash){for(const q of pws)if(await hash(q,u.salt)===u.hash){okp=1;break}}else if(pws.includes(nid))okp=1;if(okp)hits.push({u,sc:by[u.sch],must:0})}
  if(pws.includes(nid)){const have=new Set(ur.map(x=>x.sch));for(const sc of cand){if(have.has(sc.id))continue;const st=await getKeys(env,sc.id,['tea','stu']),t=(st.tea||[]).find(x=>x.k===nid),s2=(st.stu||[]).find(x=>x.k===nid);if(t||s2)hits.push({u:{nid,role:t?'tea':'par',name:(t||s2).n,sid:s2&&!t?s2.i:''},sc,must:1})}}
  if(!hits.length)return bad;
  if(hits.length>1)return J({pick:hits.map(h=>({s:h.sc.code,name:h.sc.name,role:h.u.role}))});
  const h=hits[0],u=h.u,must=(h.must||u.mc)?1:0;env.DB.prepare('update sm_schools set last=? where id=?').bind(Date.now(),h.sc.id).run().catch(()=>{});
  return J({token:await token(env,{nid:u.nid,role:u.role,name:u.name,sid:u.sid||'',sch:h.sc.id}),must,role:u.role,name:u.name})}
 if(p==='/rubai'&&req.method==='GET')return J(await rubai(env));
 if(p==='/info'&&req.method==='GET'){if(!(u0&&u0.searchParams.get('s')))return J({school:'',year:''});const sc=await schoolOf(env,u0&&u0.searchParams.get('s'));if(sc.err)return J({error:sc.err},sc.st);const st=await getKeys(env,sc.id,['set']),m=st.set||{};return J({school:m.school||sc.name,year:m.year||''})}
 if(p==='/super/status'&&req.method==='GET')return J({has:!!(await env.DB.prepare('select 1 from sm_super').first())});
 if(p==='/super/setup'){if(!env.SETUP_KEY||body.key!==env.SETUP_KEY)return J({error:'کلید نصب اشتباه است'},403);if(await env.DB.prepare('select 1 from sm_super').first())return J({error:'مدیر کل قبلاً ساخته شده است'},409);const un=String(body.u||'').trim().toLowerCase(),pw=String(body.p||'');if(!/^[a-z0-9_.-]{3,30}$/.test(un)||pw.length<8)return J({error:'نام کاربری انگلیسی (حداقل ۳ حرف) و رمز حداقل ۸ حرف لازم است'},400);const salt=crypto.randomUUID();await env.DB.prepare('insert into sm_super(u,salt,hash) values(?,?,?)').bind(un,salt,await hash(pw,salt)).run();return J({ok:1})}
 if(p==='/super/login'){const un=String(body.u||'').trim().toLowerCase(),r=await env.DB.prepare('select * from sm_super where u=?').bind(un).first();if(!r||await hash(String(body.p||''),r.salt)!==r.hash)return bad;return J({token:await token(env,{nid:un,role:'sup',name:'مدیر کل',sid:'',sch:'*'})})}
 const au=await verify((req.headers.get('Authorization')||'').slice(7),env.JWT_SECRET);if(!au)return J({error:'ابتدا وارد شوید'},401);
 if(au.role==='sup'){if(p.startsWith('/super/'))return await superApi(req,env,p,body,au,u0);return J({error:'دسترسی ندارید'},403)}if(p.startsWith('/super/'))return J({error:'دسترسی ندارید'},403);
 const SCH=au.sch||'main',scr=await env.DB.prepare('select active from sm_schools where id=?').bind(SCH).first();if(!scr||!scr.active)return J({error:'این مدرسه غیرفعال است؛ با مدیر سامانه تماس بگیرید.'},403);
 if(p==='/users'&&au.role==='adm'){const r=await env.DB.prepare("select nid from sm_users where sch=? and role!='adm'").bind(SCH).all();return J({changed:(r.results||[]).map(x=>x.nid)})}
 if(p==='/reset'&&au.role==='adm'){await env.DB.prepare("delete from sm_users where sch=? and nid=? and role!='adm'").bind(SCH,nz(body.nid)).run();return J({ok:1})}
 if(p==='/password'){const pw=String(body.password||'');if(pw.length<6||pw===au.nid||nz(pw)===au.nid)return J({error:'رمز باید حداقل ۶ حرف و غیر از کد ملی باشد'},400);const salt=crypto.randomUUID();
  await env.DB.prepare('insert into sm_users(sch,nid,role,name,salt,hash,sid,mc) values(?,?,?,?,?,?,?,0) on conflict(sch,nid) do update set salt=excluded.salt,hash=excluded.hash,mc=0').bind(SCH,au.nid,au.role,au.name,salt,await hash(pw,salt),au.sid).run();return J({token:await token(env,au)})}
 if(p==='/state'&&req.method==='GET'){const me={role:au.role,name:au.name,sid:au.sid,nid:au.nid};
  if(au.role==='adm'){const g=await getRaw(env,SCH);delete g.ms;const mm=JSON.stringify(await loadMs(env,SCH));return new Response('{"me":'+JSON.stringify(me)+',"state":{'+Object.entries(g).map(([k,a])=>JSON.stringify(k)+':'+a.join('')).join(',')+(Object.keys(g).length?',':'')+'"ms":'+mm+'}}',{headers:H})}
  const st=await getS(env,SCH);st.ms=await loadMs(env,SCH);if(au.role==='tea'){const t=(st.tea||[]).find(x=>x.k===au.nid);if(t)me.name=t.n}else{const x=(st.stu||[]).find(q=>q.i===au.sid);if(x)me.name=x.n}return J({me,state:au.role==='par'?view(st,au):tview(st,au)})}
 if(p==='/state'&&req.method==='PUT'){if(au.role==='par')return J({error:'دسترسی ندارید'},403);
  if(!body.v)return J({error:'نسخهٔ سامانه به‌روز شده است؛ صفحه را یک‌بار تازه‌سازی (Refresh) کنید و دوباره وارد شوید.'},409);
  const P=body.p||{},M=body.m||{},A=body.a||{},tea=au.role==='tea',ks=[...new Set([...Object.keys(P),...Object.keys(M),...Object.keys(A)])].filter(k=>KX.test(k)&&!RO.includes(k)),cx=['cls','tt','tea','stu','rdy','force'];if(A.rc)cx.push('cd');
  const O=await getKeys(env,SCH,[...new Set([...ks,...cx])]),N={...O},W=[],mn=tea?mine(O,au):null,cs=mn?Object.keys(mn):[];
  const sf=k=>!tea?null:k==='dc'?(r=>cs.includes(r.c)):(r=>!!(mn[r.c]&&mn[r.c].has(r.s)));
  for(const k of ks){
   if(ARRK[k]&&A[k]){const f=ARRK[k],ok=sf(k);if(tea&&!['sc','hw','ex','dc'].includes(k))continue;const cur=N[k]||[],ix=new Map(cur.map((r,i)=>[r[f],i]));let arr=cur.slice();
    const u=(A[k].u||[]).filter(r=>r&&r[f]!=null&&(!ok||(ok(r)&&(!ix.has(r[f])||ok(cur[ix.get(r[f])]))))),d=new Set((A[k].d||[]).filter(id=>{const r=cur[ix.get(id)];return r&&(!ok||ok(r))}));
    for(const r of u){if(ix.has(r[f]))arr[ix.get(r[f])]=r;else{ix.set(r[f],arr.length);arr.push(r)}}if(d.size)arr=arr.filter(r=>!d.has(r[f]));N[k]=arr;W.push(k);A[k]={u,d:[...d]}}
   else if(MAPK.includes(k)&&M[k]&&typeof M[k]==='object'){if(tea&&k!=='att')continue;const b={...(N[k]||{})};for(const[sk,v]of Object.entries(M[k])){if(tea&&!cs.includes(sk.split('|')[1]))continue;if(v===null)delete b[sk];else b[sk]=v}N[k]=b;W.push(k)}
   else if(k in P&&!tea&&!ARRK[k]&&!MAPK.includes(k)){N[k]=P[k];W.push(k)}}
  const q=[];W.forEach(k=>q.push(...wr(env,SCH,k,N[k])));q.push(...await saveEv(env,SCH,body.q&&au.role==='adm'?[]:genEv(au,O,N,P,M,A)));if(W.includes('stu')||W.includes('tea')||(W.includes('set')&&N.set&&N.set.school))q.push(env.DB.prepare('update sm_schools set ns=?,nt=?,name=coalesce(?,name) where id=?').bind((N.stu||[]).length,(N.tea||[]).length,(W.includes('set')&&N.set&&N.set.school)||null,SCH));if(q.length)await env.DB.batch(q);return J({ok:1,n:W.length})}
 if(p==='/poll'&&req.method==='GET'){const a=await(await api(req,env,'/inbox',u0)).json(),b=await(await api(req,env,'/msgs',u0)).json();return J({ev:a.ev||[],seen:a.seen||0,ms:b.ms||[]})}
 if(p==='/msgs'&&req.method==='GET'){const all=await loadMs(env,SCH);if(au.role==='adm')return J({ms:all});const st=await getKeys(env,SCH,['stu','cls','tea','tt']);st.ms=all;return J({ms:msVis(st,au)})}
 if(p==='/mbox'){const k=SCH+':mb:'+au.nid,c=await env.DB.prepare('select v from sm_kv where k=?').bind(k).first();let o={read:{},del:{}};try{if(c)o={read:{},del:{},...JSON.parse(c.v)}}catch(_){}
  if(req.method==='GET')return J(o);
  for(const id of Array.isArray(body.read)?body.read.slice(0,200):[])o.read[String(id).slice(0,12)]=1;{const dl=Array.isArray(body.del)?body.del.slice(0,200):[];for(const id of dl)if(/^e\d+$/.test(String(id)))o.del[String(id).slice(0,12)]=1;const mi=dl.map(String).filter(id=>MID.test(id));for(let i=0;i<mi.length;i+=40)await delMsgs(env,SCH,au,mi.slice(i,i+40))}
  for(const m of['read','del']){const ks=Object.keys(o[m]);if(ks.length>4000)ks.slice(0,ks.length-4000).forEach(x=>delete o[m][x])}
  await env.DB.prepare('insert or replace into sm_kv(k,v) values(?,?)').bind(k,JSON.stringify(o)).run();return J({ok:1})}
 if(p==='/inbox'){const now=Date.now(),rs=((await env.DB.prepare('select id,t,k,x,d,c,s,g,j,a,b,bn,r from sm_ev where sch=? and t>? order by t desc limit 600').bind(SCH,now-45*864e5).all()).results||[]).map(e=>({...e,c:pj(e.c),s:pj(e.s),g:pj(e.g),j:pj(e.j)})),sk=await env.DB.prepare('select v from sm_kv where k=?').bind(SCH+':seen:'+au.nid).first();let f;
  if(au.role==='adm')f=e=>e.a===1;else{const st=await getKeys(env,SCH,[au.role==='par'?'stu':'tea']);
   if(au.role==='par'){const s=(st.stu||[]).find(x=>x.i===au.sid),C=s?s.c:'';f=e=>!e.a&&e.b!==au.nid&&(e.s?e.s.includes(au.sid):!!(e.c&&(e.c.includes('*')||e.c.includes(C))))}
   else{const t=(st.tea||[]).find(x=>x.k===au.nid),id=t?t.i:'-';f=e=>!e.a&&e.k==='پیام'&&e.r!=='tea'&&e.b!==au.nid&&!!e.g&&(e.g.includes('*')||e.g.includes(id))}}
  return J({seen:sk?+sk.v||0:0,ev:rs.filter(f).slice(0,150).map(e=>({i:e.id,t:e.t,k:e.k,x:e.x,d:e.d||'',j:e.j||[],by:e.bn||'',me:e.b===au.nid?1:0}))})}
 if(p==='/seen'){const t=Math.min(Math.max(+body.t||0,0),Date.now());await env.DB.prepare("insert into sm_kv(k,v) values(?,?) on conflict(k) do update set v=case when cast(excluded.v as integer)>cast(v as integer) then excluded.v else v end").bind(SCH+':seen:'+au.nid,String(t)).run();return J({ok:1})}
 if(p==='/msg/del'&&req.method==='POST'){const ids=Array.isArray(body.ids)?body.ids:[];if(!ids.length)return J({error:'پیامی انتخاب نشده است'},400);return J({ok:1,deleted:await delMsgs(env,SCH,au,ids)})}
 if(p==='/msg'){const x=String(body.x||'').trim();if(!x)return J({error:'پیام خالی است'},400);if(x.length>500)return J({error:'متن پیام حداکثر ۵۰۰ کاراکتر باشد.'},400);
  let to=body.to;if(!to&&body.h)to=nmsg({h:String(body.h),r:au.role,x}).to;if(!to||!['all','tea','g','c','s','t','m'].includes(to.k))return J({error:'گیرنده مشخص نیست'},400);
  to={k:to.k,v:Array.isArray(to.v)?to.v.map(String).slice(0,120):to.v===undefined?undefined:String(to.v)};
  const O=await getKeys(env,SCH,['stu','cls','tt','set','tea']),stu=O.stu||[],cls=O.cls||[],no=(m,c)=>J({error:m||'ارسال به این گیرنده برای شما مجاز نیست'},c||403);let ai='m';
  const tchOf=c=>{const o=new Set();Object.values((O.tt||{})[c]||{}).forEach(y=>pr(y).forEach(p=>p.t&&o.add(p.t)));return[...o]};
  if(au.role==='par'){const s=stu.find(q=>q.i===au.sid);if(!s)return no();ai=s.i;if(to.k==='t'){const ts=tchOf(s.c);to.v=(to.v||[]).filter(id=>ts.includes(id));if(!to.v.length)return no('این دبیر در کلاس شما تدریس نمی‌کند.')}else if(to.k!=='m')return no()}
  else if(au.role==='tea'){const t=(O.tea||[]).find(q=>q.k===au.nid),my=Object.keys(mine(O,au));ai=t?t.i:'';
   if(to.k==='c'){to.v=(to.v||[]).filter(c=>my.includes(c));if(!to.v.length)return no()}
   else if(to.k==='s'){const ok=new Set(stu.filter(q=>my.includes(q.c)).map(q=>q.i));to.v=(to.v||[]).filter(id=>ok.has(id));if(!to.v.length)return no('فقط به دانش‌آموزان کلاس‌های خودتان می‌توانید پیام بدهید.')}
   else if(to.k!=='m')return no()}
  else{if(['s','t','c'].includes(to.k)&&!(to.v||[]).length)return no('گیرنده‌ای انتخاب نشده است.',400);if(to.k==='m')return no('مدیر نمی‌تواند به خودش پیام بدهد.',400)}
  const lb=msgLabel(au,O,to.k==='c'?'c'+to.v[0]:to.k==='s'?'d'+to.v[0]:''),msg={i:'m'+crypto.randomUUID().replace(/-/g,'').slice(0,9),r:au.role,n:au.name,l:lb,ai,a:au.nid,to,x,t:Date.now()};
  const E=[],u='ms:'+msg.i,base={k:'پیام',x:au.role==='par'?'پیام جدید از '+lb:'پیام '+lb,u};
  if(to.k==='all')E.push({...base,c:['*'],g:['*']});else if(to.k==='tea')E.push({...base,g:['*']});
  else if(to.k==='g'){const cc=cls.filter(c=>c.g===to.v).map(c=>c.i);E.push({...base,c:cc,g:au.role==='adm'?[...new Set(cc.flatMap(tchOf))]:undefined})}
  else if(to.k==='c')E.push({...base,c:to.v,g:au.role==='adm'?[...new Set(to.v.flatMap(tchOf))]:undefined});
  else if(to.k==='s')E.push({...base,s:to.v});else if(to.k==='t')E.push({...base,g:to.v});
  const cnm=c=>(cls.find(q=>q.i===c)||{}).n||c,ds=to.k==='all'?'کل مدرسه':to.k==='tea'?'همهٔ دبیران':to.k==='g'?'پایه '+to.v:to.k==='c'?'کلاس '+to.v.map(cnm).join('، '):to.k==='s'?pd((to.v||[]).length)+' دانش‌آموز':to.k==='t'?pd((to.v||[]).length)+' دبیر':'مدیر آموزشگاه';
  E.push({a:1,k:'پیام',x:lb+': پیام به «'+ds+'»',u:'msa:'+u});
  const ev=E.map(e=>({...e,b:au.nid,bn:lb,r:au.role})),q=[env.DB.prepare('insert into sm_msg(sch,i,t,r,n,l,ai,a,tk,tv,x) values(?,?,?,?,?,?,?,?,?,?,?)').bind(SCH,msg.i,msg.t,msg.r,msg.n,msg.l,msg.ai||'',msg.a,to.k,to.v===undefined?null:JSON.stringify(to.v),x),env.DB.prepare('delete from sm_msg where sch=? and i not in (select i from sm_msg where sch=? order by t desc limit 2000)').bind(SCH,SCH),...await saveEv(env,SCH,ev)];await env.DB.batch(q);return J({ok:1})}
 {const oc=await ocApi(env,SCH,au,p,body,req);if(oc)return oc}
 return J({error:'پیدا نشد'},404)}

// ===================== ONLINE CLASS (rooms) =====================
const OCS=env=>'oc1:'+(env.OC_SECRET||env.JWT_SECRET),RLM={adm:'host',tea:'host',par:'mem'},OSTALE=7*3600e3;
const ocSet=o=>{o=o&&typeof o==='object'?o:{};return{chat:['all','host','off'].includes(o.chat)?o.chat:'all',mic:o.mic?1:0,cam:o.cam?1:0,board:o.board?1:0,lobby:0}};
const ocPj=s=>{try{return JSON.parse(s)}catch(e){return{}}};
const rid=n=>[...crypto.getRandomValues(new Uint8Array(n))].map(b=>b.toString(16).padStart(2,'0')).join('').slice(0,n);
const ocStub=(env,sc,sid)=>env.ROOM.get(env.ROOM.idFromName(sc+':'+sid));
const ocOid=async(env,sc,nid)=>[...new Uint8Array(await crypto.subtle.sign('HMAC',await hk(OCS(env)),enc.encode('id:'+sc+':'+nid)))].map(x=>x.toString(16).padStart(2,'0')).join('').slice(0,12);
const ocIce=env=>{try{const a=JSON.parse(env.OC_ICE);if(Array.isArray(a))return a}catch(e){}return[{urls:'stun:stun.cloudflare.com:3478'}]};
const ocWsBase=env=>/^wss?:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(env.OC_WS_BASE||'')?env.OC_WS_BASE:'';
async function ocApi(env,SCH,au,p,body,req){
 if(!p.startsWith('/oc/'))return null;
 if(!env.ROOM)return J({error:'کلاس آنلاین هنوز فعال نشده است.'},503);
 const Tq=a=>env.DB.prepare(a),now=Date.now(),post=req.method==='POST',bad=(m,c)=>J({error:m},c||400);
 const st=await getKeys(env,SCH,['stu','cls','tea','tt','set']);
 let my=null;
 if(au.role==='tea')my=new Set(Object.keys(mine(st,au)));
 else if(au.role==='par'){const s=(st.stu||[]).find(x=>x.i===au.sid);my=new Set(s&&s.c?[s.c]:[])}
 else if(au.role!=='adm')return bad('دسترسی ندارید',403);
 const can=r=>!my||my.has(r.cls);
 const room=async id=>/^r[0-9a-f]{9}$/.test(id)?await Tq('select id,cls,name,settings,active from oc_rooms where sch=? and id=?').bind(SCH,id).first():null;
 const open=async id=>await Tq('select id,t0 from oc_sessions where sch=? and room=? and t1 is null and t0>? order by t0 desc limit 1').bind(SCH,id,now-OSTALE).first();
 const lbl=(cls,host)=>{if(!(st.tea||[]).some(t=>t.k===host))return 'مدیر';try{return msgLabel({role:'tea',nid:host,name:''},st,'c'+cls)}catch(e){return 'دبیر'}};
 const tot=c=>(st.stu||[]).filter(s=>s.c===c).length;
 const sessions=async()=>{
  const ss=(await Tq('select id,room,host,t0 from oc_sessions where sch=? and t1 is null and t0>?').bind(SCH,now-OSTALE).all()).results||[];
  const pr=(await Tq("select sid,count(distinct nid) c from oc_presence where sch=? and t_out is null and rl='mem' group by sid").bind(SCH).all()).results||[];
  const pm=new Map(pr.map(r=>[r.sid,r.c]));return new Map(ss.map(s=>[s.room,{...s,n:pm.get(s.id)||0}]))};
 const allRooms=async()=>(await Tq('select id,cls,name,settings,active from oc_rooms where sch=? order by name').bind(SCH).all()).results||[];
 if(p==='/oc/rooms'&&req.method==='GET'){
  let rs=await allRooms();if(my)rs=rs.filter(can);
  const sm=await sessions();
  return J({rooms:rs.map(r=>{const s=sm.get(r.id),o={id:r.id,cls:r.cls,name:r.name,active:!!r.active,live:!!s,rl:RLM[au.role],set:ocSet(ocPj(r.settings))};
   if(s){o.by=lbl(r.cls,s.host);o.since=s.t0;if(au.role!=='par'){o.n=s.n;o.tot=tot(r.cls)}}return o})})}
 if(p==='/oc/monitor'&&req.method==='GET'){
  if(au.role!=='adm'&&au.role!=='tea')return bad('دسترسی ندارید',403);
  let rs=await allRooms();if(my)rs=rs.filter(can);const sm=await sessions(),live=[],hs=new Set();
  for(const r of rs){const s=sm.get(r.id);if(s){live.push({id:r.id,name:r.name,cls:r.cls,by:lbl(r.cls,s.host),since:s.t0,n:s.n,tot:tot(r.cls)});if((st.tea||[]).some(t=>t.k===s.host))hs.add(s.host)}}
  return J({rooms:rs.length,count:live.length,present:live.reduce((a,x)=>a+x.n,0),teachers:hs.size,live})}
 if(p==='/oc/rooms'&&post){
  if(au.role!=='adm')return bad('دسترسی ندارید',403);
  const cl=(st.cls||[]).filter(c=>body.all?true:c.i===String(body.cls||''));
  if(!cl.length)return bad('کلاس پیدا نشد',404);
  const rs=await env.DB.batch(cl.map(c=>Tq('insert or ignore into oc_rooms(sch,id,cls,name,settings,active,created) values(?,?,?,?,?,1,?)').bind(SCH,'r'+rid(9),String(c.i),String(c.n||c.i).slice(0,60),JSON.stringify(ocSet({})),now)));
  return J({ok:1,created:rs.reduce((a,r)=>a+((r.meta&&r.meta.changes)||0),0)})}
 if(p==='/oc/settings'&&post){
  const r=await room(String(body.room||''));if(!r)return bad('کلاس آنلاین پیدا نشد',404);
  if(au.role==='par'||!can(r))return bad('دسترسی ندارید',403);
  const set=ocSet({...ocSet(ocPj(r.settings)),...(body.settings&&typeof body.settings==='object'?body.settings:{})});
  await Tq('update oc_rooms set settings=? where sch=? and id=?').bind(JSON.stringify(set),SCH,r.id).run();
  const ss=await open(r.id);
  if(ss)try{await ocStub(env,SCH,ss.id).fetch('https://do/internal/set',{method:'POST',headers:{'x-oc-int':'1'},body:JSON.stringify(set)})}catch(e){}
  return J({ok:1,set})}
 if(p==='/oc/join'&&post){
  const r=await room(String(body.room||''));if(!r||!r.active)return bad('کلاس آنلاین پیدا نشد',404);
  if(!can(r))return bad('دسترسی ندارید',403);
  const rl=RLM[au.role];let ss=await open(r.id);
  if(!ss){
   if(rl!=='host')return bad('جلسه هنوز شروع نشده است؛ پس از ورود دبیر، خودکار وارد می‌شوید.',409);
   await Tq('insert into oc_sessions(sch,id,room,d,t0,t1,host) select ?,?,?,?,?,null,? where not exists(select 1 from oc_sessions where sch=? and room=? and t1 is null and t0>?)').bind(SCH,'s'+rid(11),r.id,new Date(now).toISOString().slice(0,10),now,au.nid,SCH,r.id,now-OSTALE).run();
   ss=await open(r.id);if(!ss)return bad('شروع جلسه ممکن نشد',500)}
  const hs=await Tq('select host from oc_sessions where sch=? and id=?').bind(SCH,ss.id).first();
  const set=ocSet(ocPj(r.settings)),me=await ocOid(env,SCH,au.nid),wb=ocWsBase(env);
  const ticket=await sign({aud:'oc',sch:SCH,room:r.id,sid:ss.id,sub:au.nid,n:me,nm:au.name,rl,set,jti:rid(12),exp:Math.floor(now/1000)+60},OCS(env));
  let roster;
  if(rl!=='mem'){roster=await Promise.all((st.stu||[]).filter(s=>s.c===r.cls).map(async s=>({o:await ocOid(env,SCH,s.k),nm:String(s.n||'')})));roster.sort((a,b)=>a.nm.localeCompare(b.nm,'fa'))}
  return J({ticket,rl,sid:ss.id,me,by:lbl(r.cls,hs&&hs.host),room:{id:r.id,name:r.name,cls:r.cls},set,ws:wb?wb+'/api/oc/ws/'+r.id:null,roster,ice:ocIce(env)})}
 if((p==='/oc/file'||p==='/oc/fileget')&&post){
   const r=await room(String(body.room||''));if(!r)return bad('کلاس آنلاین پیدا نشد',404);
   if(!can(r))return bad('دسترسی ندارید',403);
   const ss=await open(r.id);if(!ss)return bad('جلسه فعال نیست.',409);
   const x=await ocStub(env,SCH,ss.id).fetch('https://do/internal/'+p.slice(4),{method:'POST',headers:{'x-oc-int':'1'},body:JSON.stringify({...body,n:await ocOid(env,SCH,au.nid),rl:RLM[au.role]})});
   return J(await x.json(),x.status)}
  if(p==='/oc/end'&&post){
  const r=await room(String(body.room||''));if(!r)return bad('کلاس آنلاین پیدا نشد',404);
  if(au.role==='par'||!can(r))return bad('دسترسی ندارید',403);
  const ss=await open(r.id);if(!ss)return J({ok:1});
  try{await ocStub(env,SCH,ss.id).fetch('https://do/internal/end',{method:'POST',headers:{'x-oc-int':'1'}})}catch(e){}
  await Tq('update oc_sessions set t1=? where sch=? and id=? and t1 is null').bind(now,SCH,ss.id).run();
  return J({ok:1})}
 return null}
async function ocTest(req,env,u){
 if(u.pathname==='/api/oc/wstest'){
  if(req.headers.get('Upgrade')!=='websocket')return new Response('no upgrade header',{status:426});
  const[c,v]=Object.values(new WebSocketPair());v.accept();v.send('ok');return new Response(null,{status:101,webSocket:c})}
 let d='OK';
 if(!env.ROOM)d='binding ROOM missing';else try{const r=await env.ROOM.get(env.ROOM.idFromName('diag')).fetch('https://do/internal/diag');if(!r.ok)d='status '+r.status}catch(e){d=String(e&&e.message||e).slice(0,300)}
 const esc=x=>x.replace(/[<>&]/g,'');
 return page('<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><body dir=ltr style="font:18px sans-serif;padding:20px"><p>1) Room: <b>'+esc(d)+'</b></p><p>2) WebSocket: <b id=w>testing...</b></p><script>const w=document.getElementById("w"),s=new WebSocket(location.origin.replace("http","ws")+"/api/oc/wstest");let ok=0;s.onmessage=()=>{ok=1;w.textContent="OK"};s.onclose=e=>{if(!ok)w.textContent="FAILED (code "+e.code+")"};setTimeout(()=>{if(!ok)w.textContent="FAILED (timeout)"},10000)</script>')}
async function ocWs(req,env,u){
 if(!env.ROOM)return new Response('off',{status:503});
 if(req.headers.get('Upgrade')!=='websocket')return new Response('websocket only',{status:426});
 let okO=false;try{const o=req.headers.get('Origin');okO=!!o&&new URL(o).host===u.host}catch(_){}
 if(!okO)return new Response('forbidden',{status:403});
 const rm=u.pathname.slice('/api/oc/ws/'.length),pr=(req.headers.get('Sec-WebSocket-Protocol')||'').split(',')[0].trim();
 const tk=pr?await verify(pr,OCS(env)):null;
 if(!tk||tk.aud!=='oc'||tk.room!==rm||!tk.sch||!tk.sid||!/^[0-9a-f]{12}$/.test(tk.n||''))return new Response('unauthorized',{status:401});
 const h=new Headers(req.headers);h.delete('x-oc-int');
 h.set('x-oc',encodeURIComponent(JSON.stringify({sch:tk.sch,room:tk.room,sid:tk.sid,n:tk.n,i:tk.sub,nm:tk.nm,rl:tk.rl,set:tk.set,jti:tk.jti})));
 return ocStub(env,tk.sch,tk.sid).fetch(new Request('https://do/ws',{headers:h}))}
const LIVE_PAGE=(env,u)=>{const n=rid(16),own=(u.protocol==='https:'?'wss://':'ws://')+u.host,wb=ocWsBase(env),html=new TextDecoder().decode(Uint8Array.from(atob(LIVE_B64),c=>c.charCodeAt(0))).replaceAll('__N__',n).replace('<head>','<head>'+IC_LINKS);
 return new Response(html,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Permissions-Policy':'camera=(), microphone=(self), geolocation=()',
  'Content-Security-Policy':"default-src 'none'; script-src 'nonce-"+n+"'; font-src data: blob:; style-src 'unsafe-inline'; frame-src 'self'; connect-src 'self' "+own+(wb?' '+wb:'')+"; img-src 'self' data: blob:; media-src 'self' blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"}})};
const SQ=s=>String(s).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g,'');
const vStroke=o=>{
 if(!o||typeof o.id!=='string'||!/^[a-z0-9]{6,16}$/.test(o.id))return null;
 const c=typeof o.c==='string'&&/^#[0-9a-fA-F]{6}$/.test(o.c)?o.c:null,w=Number.isInteger(o.w)&&o.w>=1&&o.w<=40?o.w:null;
 if(!c||!w||!Array.isArray(o.p)||o.p.length<1||o.p.length>2000)return null;
 const p=[];for(const q of o.p){if(!Array.isArray(q)||q.length!==2)return null;const x=+q[0],y=+q[1];if(!(x>=-0.05&&x<=1.05&&y>=-0.05&&y<=1.05))return null;p.push([Math.round(x*1e4)/1e4,Math.round(y*1e4)/1e4])}
 return{id:o.id,c,w,p}};
export class Room{
 constructor(ctx,env){this.ctx=ctx;this.env=env;this.sql=ctx.storage.sql;this.M=null;this.rl=new Map();this.q=0;
  ctx.blockConcurrencyWhile(async()=>{
   for(const q of ["create table if not exists meta(k text primary key,v text)","create table if not exists perm(n text primary key,board int,mic int,cam int)","create table if not exists stk(seq integer primary key autoincrement,id text unique,pg int,a text,c text,w int,np int,p text)","create index if not exists stk_pg on stk(pg)","create table if not exists chat(seq integer primary key autoincrement,t int,n text,nm text,r text,x text)","create table if not exists files(id text primary key,name text,type text,size int,d blob)","create table if not exists jti(j text primary key,e int)","create table if not exists docs(id text primary key,np int,orig int)","create table if not exists pgs(id text,n int,d blob,primary key(id,n))","create table if not exists media(id text primary key,k text,nch int,done int)","create table if not exists mch(id text,n int,d blob,primary key(id,n))"])this.sql.exec(q);
   const r=this.sql.exec("select v from meta where k='m'").toArray();if(r.length){this.M=JSON.parse(r[0].v);if(!this.M.ok)this.M.ok=[]}});
  ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping','pong'))}
 saveM(){this.sql.exec("insert or replace into meta(k,v) values('m',?)",JSON.stringify(this.M))}
 socks(){return this.ctx.getWebSockets()}
 att(w){return w.deserializeAttachment()||{}}
 bc(o,ex,only){const s=JSON.stringify(o);for(const w of this.socks()){const a=this.att(w);if(!a.n||a.w||a.x)continue;if(ex&&a.cid===ex)continue;if(only==='p'&&a.rl==='mem')continue;try{w.send(s)}catch(e){}}}
 snd(w,o){try{w.send(JSON.stringify(o))}catch(e){}}
 err(w,c){this.snd(w,{t:'err',c})}
 wq(ex){return this.socks().map(w=>this.att(w)).filter(a=>a.w&&!a.x&&a.cid!==ex).map(a=>({n:a.n,nm:a.nm}))}
 pushWq(ex){this.bc({t:'wq',l:this.wq(ex)},null,'p')}
 take(me,k,cap,rate){const key=me.cid+k,now=Date.now();let b=this.rl.get(key);if(!b)b={t:cap,l:now,v:0};b.t=Math.min(cap,b.t+(now-b.l)/1000*rate);b.l=now;this.rl.set(key,b);if(b.t<1){b.v++;return false}b.t-=1;return true}
 abusive(me){for(const k of ['chat','b','hand','x']){const b=this.rl.get(me.cid+k);if(b&&b.v>300)return true}return false}
 muteCheck(){for(const w of this.socks()){const a=this.att(w);if(a.m&&!a.x&&!this.eff(a,'mic')){a.m=0;w.serializeAttachment(a);this.bc({t:'mic',n:a.n,v:0})}}}
 files(){return this.sql.exec("select f.id,f.name,f.size,coalesce(o.np,0) np,coalesce(o.orig,0) orig,coalesce(m.k,'') m,coalesce(m.nch,0) mn from files f left join docs o on o.id=f.id left join media m on m.id=f.id where m.id is null or m.done=1 order by f.rowid").toArray()}
  mnow(){const m=this.M&&this.M.media;if(!m)return null;return{id:m.id,k:m.k,pl:m.pl?1:0,pos:Math.max(0,m.pos+(m.pl?(Date.now()-m.ts)/1000:0))}}
 permOf(n){const r=this.sql.exec('select board,mic,cam from perm where n=?',n).toArray()[0];return r||{board:null,mic:null,cam:null}}
 eff(me,k){if(me.rl==='host')return 1;const p=this.permOf(me.n)[k];if(p!==null&&p!==undefined)return p?1:0;return me.rl==='mem'&&this.M.set[k]?1:0}
 users(){const m=new Map();for(const w of this.socks()){const a=this.att(w);if(a.n&&!a.w&&!a.x)m.set(a.n,{n:a.n,nm:a.nm,rl:a.rl,h:a.h?1:0,m:a.m?1:0,rt:a.rt||0})}return[...m.values()]}
 strokes(pg){return this.sql.exec('select id,a,c,w,p from stk where pg=? order by seq',pg).toArray().map(r=>({id:r.id,a:r.a,c:r.c,w:r.w,p:JSON.parse(r.p)}))}
 aud(by,ev,x){this.ctx.waitUntil(this.env.DB.prepare('insert into oc_audit(sch,t,b,ev,room,x) values(?,?,?,?,?,?)').bind(this.M.sch,Date.now(),by,ev,this.M.room,String(x||'').slice(0,200)).run().catch(()=>{}))}
 bgOf(pg){return(this.M.bg||{})[pg]||null}
  pageMsg(){return{t:'pg',n:this.M.pg,np:this.M.np,q:this.q,bg:this.bgOf(this.M.pg),strokes:this.strokes(this.M.pg)}}
 async enter(ws,me){
  try{await this.env.DB.prepare('insert into oc_presence(sch,sid,nid,nm,rl,t_in,t_out) values(?,?,?,?,?,?,null)').bind(this.M.sch,this.M.sid,me.i||me.n,me.nm,me.rl,Date.now()).run()}catch(e){}
  const perms={};for(const r of this.sql.exec('select n,board,mic,cam from perm').toArray())perms[r.n]={board:r.board,mic:r.mic,cam:r.cam};
  const chat=this.sql.exec('select seq,t,n,nm,r,x from chat order by seq desc limit 50').toArray().reverse().map(r=>({i:r.seq,t:r.t,n:r.n,nm:r.nm,r:r.r,x:r.x}));
  const h={t:'hello',files:this.files(),media:this.mnow(),you:{n:me.n,nm:me.nm,rl:me.rl},s:this.M.set,pg:this.M.pg,np:this.M.np,q:this.q,bg:this.bgOf(this.M.pg),view:this.view||null,perms,users:this.users(),chat,strokes:this.strokes(this.M.pg)};
  if(me.rl!=='mem')h.wq=this.wq();
  this.snd(ws,h);this.bc({t:'u+',u:{n:me.n,nm:me.nm,rl:me.rl,h:0}},me.cid)}
 async admit(w){const a=this.att(w);if(!a.w)return;a.w=0;w.serializeAttachment(a);if(!this.M.ok.includes(a.n)){this.M.ok.push(a.n);if(this.M.ok.length>300)this.M.ok.shift();this.saveM()}await this.enter(w,a)}
 async admitAll(){for(const w of this.socks()){if(this.att(w).w)await this.admit(w)}this.pushWq()}
 async fetch(req){
  const u=new URL(req.url);
  if(u.pathname==='/internal/diag'){this.sql.exec('select 1').toArray();return new Response('ok')}
  if(u.pathname.startsWith('/internal/')){
   if(req.headers.get('x-oc-int')!=='1'||!this.M)return new Response('no',{status:403});
   if(u.pathname==='/internal/file'||u.pathname==='/internal/fileget'){
     const q=ocPj(await req.text()),no=(m,c)=>new Response(JSON.stringify({error:m}),{status:c||400}),ok=o=>new Response(JSON.stringify(o));
     if(this.M.st!=='live')return no('جلسه پایان یافته است.',410);
     if(this.M.ban.includes(q.n)||(q.rl==='mem'&&this.M.set.lobby&&!this.M.ok.includes(q.n)))return no('دسترسی ندارید',403);
     const bytes=t=>{try{return Uint8Array.from(atob(String(t||'')),c=>c.charCodeAt(0))}catch(e){return new Uint8Array(0)}};
     if(u.pathname==='/internal/fileget'){const id=String(q.id||''),f=this.sql.exec('select name,type,d from files where id=?',id).toArray()[0];if(!f)return no('فایل پیدا نشد',404);if(q.mc!==undefined){const mm=this.sql.exec('select done from media where id=?',id).toArray()[0];if(!mm||!mm.done)return no('رسانه پیدا نشد',404);const cr=this.sql.exec('select d from mch where id=? and n=?',id,Number(q.mc)||0).toArray()[0];if(!cr)return no('قطعه پیدا نشد',404);const cd=new Uint8Array(cr.d);let cx='';for(let i=0;i<cd.length;i+=32768)cx+=String.fromCharCode(...cd.subarray(i,i+32768));return ok({name:f.name,type:f.type,data:btoa(cx)})}
      const r=q.orig?f:this.sql.exec('select d from pgs where id=? and n=?',id,Number(q.p)||1).toArray()[0];if(!r)return no('صفحه پیدا نشد',404);
      const d=new Uint8Array(r.d);let x='';for(let i=0;i<d.length;i+=32768)x+=String.fromCharCode(...d.subarray(i,i+32768));return ok({name:f.name,type:f.type,data:btoa(x)})}
     if(q.rl!=='host')return no('دسترسی ندارید',403);
     if(q.mk){const mb=bytes(q.mdata),n=Number(q.mc);if(!mb.length||mb.length>1100000||!Number.isInteger(n)||n<0||n>=40)return no('قطعهٔ رسانه نامعتبر است.');const used=this.sql.exec('select coalesce(sum(length(d)),0) s from mch').toArray()[0].s;if(used+mb.length>64000000)return no('حجم رسانه‌های این جلسه از حد مجاز بیشتر شد.');let fid=String(q.id||''),nch;if(!fid){if(n!==0)return no('شروع ارسال نامعتبر است.');const tp=String(q.type||'').toLowerCase().slice(0,100),kind=/^audio\/[a-z0-9.+-]+$/.test(tp)?'a':/^video\/[a-z0-9.+-]+$/.test(tp)?'v':'';nch=Number(q.nch);if(!kind||!Number.isInteger(nch)||nch<1||nch>40)return no('نوع یا حجم رسانه نامعتبر است.');if(this.files().length>=40)return no('حداکثر ۴۰ فایل در هر جلسه.');fid=rid(12);this.sql.exec('insert into files(id,name,type,size,d) values(?,?,?,?,?)',fid,SQ(q.name||'media').slice(0,100),tp,0,new Uint8Array(0));this.sql.exec('insert into docs values(?,?,?)',fid,0,0);this.sql.exec('insert into media(id,k,nch,done) values(?,?,?,0)',fid,kind,nch)}else{const o=this.sql.exec('select nch,done from media where id=?',fid).toArray()[0];if(!o||o.done||n>=o.nch)return no('افزودن قطعه ممکن نشد');nch=o.nch}this.sql.exec('insert or replace into mch(id,n,d) values(?,?,?)',fid,n,mb);if(n===nch-1){const c=this.sql.exec('select count(*) c from mch where id=?',fid).toArray()[0].c;if(c!==nch)return no('ارسال رسانه کامل نشد.');this.sql.exec('update files set size=(select sum(length(d)) from mch where id=?) where id=?',fid,fid);this.sql.exec('update media set done=1 where id=?',fid);this.bc({t:'files',l:this.files()})}return ok({ok:1,id:fid})}
     const page=bytes(q.data),orig=bytes(q.orig);if(page.length>1500000||orig.length>1500000||(!page.length&&!orig.length))return no('حجم فایل نامعتبر است.');
     let fid=String(q.id||'');
     if(fid){const o=this.sql.exec('select np from docs where id=?',fid).toArray()[0];if(!o||o.np>=60||!page.length)return no('افزودن صفحه ممکن نشد');this.sql.exec('insert into pgs values(?,?,?)',fid,o.np+1,page);this.sql.exec('update docs set np=np+1 where id=?',fid)}
     else{if(this.files().length>=40)return no('حداکثر ۴۰ فایل در هر جلسه.');fid=rid(12);
      this.sql.exec('insert into files(id,name,type,size,d) values(?,?,?,?,?)',fid,SQ(q.name||'file').slice(0,100),String(q.type||'').slice(0,100),orig.length,orig);
      if(page.length)this.sql.exec('insert into pgs values(?,?,?)',fid,1,page);this.sql.exec('insert into docs values(?,?,?)',fid,page.length?1:0,orig.length?1:0)}
     this.bc({t:'files',l:this.files()});return ok({ok:1,id:fid})}
    if(u.pathname==='/internal/end'){await this.endSession('api');return new Response('ok')}
   if(u.pathname==='/internal/set'){this.M.set=ocSet(ocPj(await req.text()));this.saveM();this.bc({t:'set',s:this.M.set});if(!this.M.set.lobby)await this.admitAll();return new Response('ok')}
   return new Response('no',{status:404})}
  if(req.headers.get('Upgrade')!=='websocket')return new Response('websocket only',{status:426});
  let c;try{c=JSON.parse(decodeURIComponent(req.headers.get('x-oc')||''))}catch(e){return new Response('bad',{status:400})}
  if(!c||!/^[0-9a-f]{12}$/.test(c.n||'')||!c.jti||!c.sch||!c.room||!c.sid||!['host','obs','mem'].includes(c.rl))return new Response('bad',{status:400});
  if(!this.M){this.M={sch:c.sch,room:c.room,sid:c.sid,set:ocSet(c.set),pg:1,np:1,ban:[],ok:[],st:'live',t0:Date.now()};this.saveM();await this.ctx.storage.setAlarm(Date.now()+6*3600e3)}
  if(this.M.st!=='live')return new Response('ended',{status:410});
  if(this.M.sch!==c.sch||this.M.room!==c.room||this.M.sid!==c.sid)return new Response('forbidden',{status:403});
  this.sql.exec('delete from jti where e<?',Date.now());
  if(this.sql.exec('select 1 from jti where j=?',c.jti).toArray().length)return new Response('replay',{status:409});
  this.sql.exec('insert into jti(j,e) values(?,?)',c.jti,Date.now()+120000);
  const all=this.socks();if(all.length>=150)return new Response('full',{status:503});
  const hn=SQ(c.nm||'').slice(0,60);
  for(const w of all){const a=this.att(w);if((a.n===c.n||(c.rl==='host'&&a.rl==='host'&&a.nm===hn))&&!a.x){if(a.n!==c.n)this.bc({t:'u-',n:a.n});a.x=1;w.serializeAttachment(a);this.snd(w,{t:'err',c:'replaced'});try{w.close(4001,'replaced')}catch(e){}}}
  const pair=new WebSocketPair(),[client,server]=Object.values(pair);
  this.ctx.acceptWebSocket(server);
  const wait=c.rl==='mem'&&this.M.set.lobby&&!this.M.ok.includes(c.n);
  const me={n:c.n,i:String(c.i||'').slice(0,20),nm:SQ(c.nm||'').slice(0,60),rl:c.rl,h:0,w:wait?1:0,cid:rid(8)};
  server.serializeAttachment(me);
  if(this.M.ban.includes(me.n)){this.snd(server,{t:'err',c:'banned'});server.close(4003,'banned')}
  else if(wait){this.snd(server,{t:'wait'});this.pushWq()}
  else await this.enter(server,me);
  const pr=(req.headers.get('Sec-WebSocket-Protocol')||'').split(',')[0].trim();
  return new Response(null,{status:101,webSocket:client,headers:pr?{'Sec-WebSocket-Protocol':pr}:{}})}
 async webSocketMessage(ws,msg){
  if(typeof msg!=='string'&&!(msg instanceof ArrayBuffer)&&msg.arrayBuffer)msg=await msg.arrayBuffer();
   if(typeof msg!=='string'&&msg.byteLength<=4096){
   const a=ws.deserializeAttachment();if(!a||!this.M||this.M.st!=='live'||a.w||a.x||!a.m||!this.take(a,'au',80,50))return;
   const o=new Uint8Array(12+msg.byteLength);o.set(enc.encode(a.n));o.set(new Uint8Array(msg),12);
   for(const w of this.socks()){const t=this.att(w);if(t.n&&t.n!==a.n&&!t.w&&!t.x){try{w.send(o)}catch(e){}}}return}
  if(typeof msg!=='string'||msg.length>65536){try{ws.close(1009,'too big')}catch(e){}return}
  const me=ws.deserializeAttachment();if(!me||!this.M||this.M.st!=='live'||me.w)return;
  if(this.abusive(me)){try{ws.close(1008,'abuse')}catch(e){}return}
  let m;try{m=JSON.parse(msg)}catch(e){return this.err(ws,'bad')}
  if(!m||typeof m!=='object'||typeof m.t!=='string')return this.err(ws,'bad');
  const priv=me.rl!=='mem',host=me.rl==='host';
  switch(m.t){
   case 'chat':{
    if(!this.take(me,'chat',5,0.5))return this.err(ws,'rate');
    const md=this.M.set.chat;if(!(md==='all'||(md==='host'&&priv)||(md==='off'&&host)))return this.err(ws,'chatoff');
    const x=SQ(m.x==null?'':m.x).trim().slice(0,500);if(!x)return;
    const t=Date.now(),i=this.sql.exec('insert into chat(t,n,nm,r,x) values(?,?,?,?,?) returning seq',t,me.n,me.nm,me.rl,x).one().seq;
    this.sql.exec('delete from chat where seq<=?',i-200);
    return this.bc({t:'chat',m:{i,t,n:me.n,nm:me.nm,r:me.rl,x}})}
   case 'clrchat':{
    if(!host||!this.take(me,'x',10,2))return this.err(ws,host?'rate':'perm');
    this.sql.exec('delete from chat');this.aud(me.n,'clearchat','');return this.bc({t:'clrchat'})}
   case 'hand':{
    if(me.rl!=='mem'||!this.take(me,'hand',3,1))return this.err(ws,'rate');
    me.h=m.v?1:0;ws.serializeAttachment(me);return this.bc({t:'h',n:me.n,v:me.h})}
   case 'perm':{
    if(!priv||!this.take(me,'x',10,2))return this.err(ws,priv?'rate':'perm');
    const k=['board','mic','cam'].includes(m.k)?m.k:null,v=m.v?1:0,n=String(m.n||'');
    if(!k||(!host&&v))return this.err(ws,'perm');
    const tg=this.socks().map(w=>this.att(w)).find(a=>a.n===n&&!a.w&&!a.x);
    if(!tg||tg.rl!=='mem')return this.err(ws,'perm');
    this.sql.exec('insert into perm(n) values(?) on conflict(n) do nothing',n);
    this.sql.exec('update perm set '+k+'=? where n=?',v,n);
    this.aud(me.n,'perm',n+':'+k+'='+v);
    this.bc({t:'perm',n,k,v});if(k==='mic')this.muteCheck();return}
   case 'mic':{
     if(!this.take(me,'x',10,2))return this.err(ws,'rate');
     const v=m.v?1:0;if(v&&!this.eff(me,'mic'))return this.err(ws,'perm');
     me.m=v;ws.serializeAttachment(me);return this.bc({t:'mic',n:me.n,v})}
    case 'adm':{
    if(!priv||!this.take(me,'x',10,2))return this.err(ws,priv?'rate':'perm');
    const n=String(m.n||''),tg=this.socks().find(w=>{const a=this.att(w);return a.w&&!a.x&&a.n===n});if(!tg)return;
    this.aud(me.n,'admit',n+':'+(m.v?1:0));
    if(m.v){await this.admit(tg);return this.pushWq()}
    this.snd(tg,{t:'rej'});try{tg.close(4004,'rejected')}catch(e){}return}
   case 'admall':{if(!priv)return this.err(ws,'perm');this.aud(me.n,'admitall','');return this.admitAll()}
   case 'kick':{
    if(!priv||!this.take(me,'x',10,2))return this.err(ws,priv?'rate':'perm');
    const n=String(m.n||''),tg=this.socks().find(w=>{const a=this.att(w);return a.n===n&&!a.x}),ta=tg&&this.att(tg);
    if(n===me.n||(ta&&ta.rl!=='mem'&&!host)||(ta&&ta.rl==='host'))return this.err(ws,'perm');
    if(!this.M.ban.includes(n)){this.M.ban.push(n);this.saveM()}
    this.aud(me.n,'kick',n);
    if(tg){this.snd(tg,{t:'kicked'});try{tg.close(4003,'kicked')}catch(e){}}
    return}
   case 'unban':{
    if(!priv)return this.err(ws,'perm');
    this.M.ban=this.M.ban.filter(x=>x!==String(m.n||''));this.saveM();return}
   case 'set':{
    if(!host)return this.err(ws,'perm');
    if(m.k==='chat'&&['all','host','off'].includes(m.v)){this.M.set.chat=m.v;this.saveM();return this.bc({t:'set',s:this.M.set})}
    if(m.k==='lobby'){this.M.set.lobby=m.v?1:0;this.saveM();this.bc({t:'set',s:this.M.set});if(!this.M.set.lobby)await this.admitAll();return}
    return this.err(ws,'bad')}
   case 'sync':{
    if(!this.take(me,'x',10,2))return this.err(ws,'rate');
    return this.snd(ws,{...this.pageMsg(),rs:1})}
   case 'pg':{
    if(!host||!this.take(me,'x',10,2))return this.err(ws,host?'rate':'perm');
    const n=Number(m.n);if(!Number.isInteger(n)||n<1||n>200)return this.err(ws,'bad');
    this.M.pg=n;if(n>this.M.np)this.M.np=n;this.saveM();this.q++;this.view=null;
    return this.bc(this.pageMsg())}
    case 'show':{
     if(!host||!this.take(me,'x',10,2))return this.err(ws,host?'rate':'perm');
     const id=String(m.id||''),p=Number(m.p)||1;this.M.bg=this.M.bg||{};
     if(!id)this.M.pg=1;
     else{const o=this.sql.exec('select np from docs where id=?',id).toArray()[0];if(!o||!Number.isInteger(p)||p<1||p>o.np)return this.err(ws,'bad');
      const key=id+':'+p,old=Object.keys(this.M.bg).find(k=>this.M.bg[k]===key);
      if(old)this.M.pg=+old;else{if(this.M.np>=600)return this.err(ws,'full');this.M.pg=++this.M.np;this.M.bg[this.M.pg]=key}}
     this.saveM();this.q++;this.view=null;return this.bc(this.pageMsg())}
    case 'mshow':{
     if(!host||!this.take(me,'x',10,2))return this.err(ws,host?'rate':'perm');
     const mid=String(m.id||''),mr=this.sql.exec('select k from media where id=? and done=1',mid).toArray()[0];if(!mr)return this.err(ws,'bad');
     this.M.media={id:mid,k:mr.k,pl:0,pos:0,ts:Date.now()};this.saveM();return this.bc({t:'media',m:this.mnow(),rs:1})}
    case 'mctl':{
     if(!host||!this.M.media||!this.take(me,'p',40,20))return;const ps=+m.pos;if(!(ps>=0&&ps<=86400))return;if(m.id&&m.id!==this.M.media.id)return;
     this.M.media.pl=m.pl?1:0;this.M.media.pos=ps;this.M.media.ts=Date.now();this.saveM();return this.bc({t:'media',m:this.mnow()},me.cid)}
    case 'mclose':{
     if(!host||!this.take(me,'x',10,2))return this.err(ws,host?'rate':'perm');this.M.media=null;this.saveM();return this.bc({t:'media',m:null})}
    case 'view':{
     if(!host||!this.take(me,'p',40,20))return;const z=+m.z,x=+m.x,y=+m.y;if(!(z>=1&&z<=6&&x>=0&&x<=1&&y>=0&&y<=1))return;
     this.view={z,x,y};return this.bc({t:'view',z,x,y},me.cid)}
    case 'rtt':{const r=Math.round(+m.v);if(!(r>=0&&r<60000)||!this.take(me,'p',40,20))return;me.rt=r;ws.serializeAttachment(me);return this.bc({t:'rtt',n:me.n,v:r},null,'p')}
    case 'ptr':{
     if(!host)return;if(m.off)return this.bc({t:'ptr',off:1},me.cid);if(!this.take(me,'p',40,20))return;const x=+m.x,y=+m.y;if(!(x>=0&&x<=1&&y>=0&&y<=1))return;
     return this.bc({t:'ptr',x,y},me.cid)}
   case 'b':{
    const o=m.o;if(!o||typeof o!=='object')return this.err(ws,'bad');
    if(o.k==='clr'){if(!host)return this.err(ws,'perm');this.sql.exec('delete from stk where pg=?',this.M.pg);this.q++;this.aud(me.n,'clear','pg'+this.M.pg);return this.bc({t:'b',a:me.n,q:this.q,o:{k:'clr'}})}
    if(!this.take(me,'b',60,30))return this.err(ws,'rate');
    if(o.k==='d'){
     const id=String(o.id||''),r=this.sql.exec('select a from stk where id=? and pg=?',id,this.M.pg).toArray()[0];
     if(!r)return;if(r.a!==me.n&&!host)return this.err(ws,'perm');
     this.sql.exec('delete from stk where id=?',id);this.q++;return this.bc({t:'b',a:me.n,q:this.q,o:{k:'d',id}})}
    if(o.k==='s'||o.k==='sp'){
     if(!this.eff(me,'board'))return this.err(ws,'perm');
     const s=vStroke(o);if(!s)return this.err(ws,'bad');
     if(o.k==='sp'){if(s.p.length>300)return this.err(ws,'bad');return this.bc({t:'b',a:me.n,o:{k:'sp',...s}},me.cid)}
     const ex=this.sql.exec('select a from stk where id=?',s.id).toArray()[0];if(ex&&ex.a!==me.n)return this.err(ws,'perm');
     const cs=this.sql.exec('select count(*) c,coalesce(sum(np),0) s from stk where pg=?',this.M.pg).one();
     if(!ex&&(cs.c>=2000||cs.s+s.p.length>60000))return this.err(ws,'full');
     this.sql.exec('insert or replace into stk(id,pg,a,c,w,np,p) values(?,?,?,?,?,?,?)',s.id,this.M.pg,me.n,s.c,s.w,s.p.length,JSON.stringify(s.p));
     this.q++;return this.bc({t:'b',a:me.n,q:this.q,o:{k:'s',...s}})}
    return this.err(ws,'bad')}
   case 'end':{if(!priv)return this.err(ws,'perm');return this.endSession(me.n)}
   default:return this.err(ws,'bad')}}
 async webSocketClose(ws){await this.gone(ws)}
 async webSocketError(ws){await this.gone(ws)}
 async gone(ws){
  const me=ws.deserializeAttachment();try{ws.close()}catch(e){}
  if(!me||!this.M)return;
  for(const k of ['chat','b','hand','x','au','p'])this.rl.delete(me.cid+k);
  if(me.x)return;
  if(me.w){this.pushWq(me.cid);return}
  if(this.socks().some(w=>{const a=this.att(w);return a.cid!==me.cid&&a.n===me.n&&!a.w&&!a.x}))return;
  this.bc({t:'u-',n:me.n},me.cid);
  try{await this.env.DB.prepare('update oc_presence set t_out=? where sch=? and sid=? and nid=? and t_out is null').bind(Date.now(),this.M.sch,this.M.sid,me.i||me.n).run()}catch(e){}}
 async endSession(by){
  if(!this.M||this.M.st!=='live')return;
  this.M.st='ended';this.saveM();
  const s=JSON.stringify({t:'end'});for(const w of this.socks()){try{w.send(s)}catch(e){}}
  const now=Date.now();
  try{await this.env.DB.batch([this.env.DB.prepare('update oc_sessions set t1=? where sch=? and id=? and t1 is null').bind(now,this.M.sch,this.M.sid),this.env.DB.prepare('update oc_presence set t_out=? where sch=? and sid=? and t_out is null').bind(now,this.M.sch,this.M.sid)])}catch(e){}
  this.aud(by,'end',this.M.sid);
  await this.ctx.storage.setAlarm(now+10*60*1000);
  for(const w of this.socks()){try{w.close(4000,'ended')}catch(e){}}}
 async alarm(){if(this.M&&this.M.st==='live')await this.endSession('timeout');else await this.ctx.storage.deleteAll()}
}

let IMGB=null,IMGE=null;
