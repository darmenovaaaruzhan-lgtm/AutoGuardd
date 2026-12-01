'use strict';
// AutoGuard сервері: тәуелділіксіз Node.js (18+). Іске қосу: node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {PORT=3000,ANTHROPIC_API_KEY:KEY,AI_MODEL='claude-sonnet-5-5',CORS_ORIGIN}=process.env;
for(const l of (()=>{try{return fs.readFileSync(path.join(__dirname,'.env'),'utf8').split('\n')}catch{return[]}})()){const m=l.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/);if(m&&!process.env[m[1]]&&m[2])process.env[m[1]]=m[2]}
const KEY2=process.env.ANTHROPIC_API_KEY||KEY,MODEL=process.env.AI_MODEL||AI_MODEL;
const BASE=process.env.AI_BASE_URL,AKEY=process.env.AI_KEY||'none'; // OpenAI-үйлесімді қызмет (Gemini, Groq, OpenRouter, Ollama)
const DIR=path.join(__dirname,'data'),DBF=path.join(DIR,'db.json'),PUB=path.join(__dirname,'public');
fs.mkdirSync(DIR,{recursive:true});
let SECRET=process.env.SECRET;const SF=path.join(DIR,'secret');
if(!SECRET){try{SECRET=fs.readFileSync(SF,'utf8')}catch{SECRET=crypto.randomBytes(32).toString('hex');fs.writeFileSync(SF,SECRET,{mode:0o600})}}
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex'),salt=()=>crypto.randomBytes(8).toString('hex');
const ST=['қабылданды','жұмыста','дайын','берілді'];
const SVC=[['Компьютерлік диагностика','8 000 ₸ бастап'],['Май және сүзгіштер','18 500 ₸ бастап'],['Тежегіш жүйесі','25 000 ₸ бастап'],['Жүріс бөлігі','45 000 ₸ бастап'],['Беріліс қорабы','120 000 ₸ бастап'],['Кондиционер','25 000 ₸ бастап']];
const HOURS='Дүйсенбі–Жұма: 09:00–19:00, Сенбі: 10:00–16:00',CONTACT='Алматы қ., Рыскұлов даңғылы 100; тел. +7 727 300 00 00; info@autoguard.kz';
let db;try{db=JSON.parse(fs.readFileSync(DBF,'utf8'))}catch{}
const save=()=>{fs.writeFileSync(DBF+'.tmp',JSON.stringify(db));fs.renameSync(DBF+'.tmp',DBF)};
if(!db){db={users:{},repairs:[],audit:[],subs:[]};
 if(process.env.SEED_DEMO!=='0'){
  [['client@autoguard.kz','Klient#2026','Асқар Нұрланов','+7 701 111 22 33','client'],['mechanic@autoguard.kz','Mech#2026','Бауыржан Механик','+7 702 222 33 44','mechanic'],['manager@autoguard.kz','Mgr#2026','Дана Менеджер','+7 705 333 44 55','manager']]
  .forEach(([e,p,n,ph,r])=>{const s=salt();db.users[e]={name:n,phone:ph,role:r,salt:s,h:hash(p,s)}});
  db.repairs=[[1,'Асқар Нұрланов','Toyota Camry','Тежегіш тақтайшаларын ауыстыру','жұмыста',45000],[2,'Айгерім Серікқызы','Hyundai Tucson','Май мен сүзгіштерді ауыстыру','жұмыста',18500],[3,'Ерболат Смағұлов','Kia Rio','Беріліс қорабын жөндеу','қабылданды',275000],[4,'Асқар Нұрланов','Lexus RX 350','Жүріс бөлігін жөндеу','жұмыста',120000],[5,'Айбек Төлеубаев','Chevrolet Cobalt','Аккумуляторды ауыстыру','дайын',62000],[6,'Мадина Оразбаева','Skoda Octavia','Кондиционерді толтыру','берілді',25000]]
  .map(([id,client,car,work,status,cost])=>({id,client,car,work,status,cost}))}
 save()}
// токен (HMAC)
const mac=p=>crypto.createHmac('sha256',SECRET).update(p).digest('base64url');
const sign=(em,ttl)=>{const p=Buffer.from(JSON.stringify({em,exp:Date.now()+ttl})).toString('base64url');return p+'.'+mac(p)};
const verify=t=>{try{const[p,s]=t.split('.'),k=mac(p);if(s.length!==k.length||!crypto.timingSafeEqual(Buffer.from(s),Buffer.from(k)))return null;const d=JSON.parse(Buffer.from(p,'base64url'));return d.exp>Date.now()?d:null}catch{return null}};
const authU=req=>{const d=verify((req.headers.authorization||'').slice(7)),u=d&&db.users[d.em];return u?{...u,email:d.em,exp:d.exp}:null};
const pub=u=>({email:u.email,name:u.name,phone:u.phone,role:u.role});
const fail=(c,m)=>{throw Object.assign(new Error(m),{status:c})};
const need=(u,role,msg)=>{if(!u)fail(401,'Алдымен жүйеге кіріңіз');if(u.role!==role)fail(403,'Рұқсат жоқ (permission denied): '+msg)};
const mailOk=v=>/^\S+@\S+\.\S+$/.test(v)&&v.length<120,phOk=v=>/^\+?[0-9\s()-]{10,18}$/.test(v),dg=v=>String(v).replace(/\D/g,'');
const pwErr=p=>typeof p!=='string'||p.length<8?'Пароль кемінде 8 таңбадан тұруы керек':p.length>100?'Пароль тым ұзын':!/[A-Za-zА-Яа-яӘәҒғҚқҢңӨөҰұҮүҺһІі]/.test(p)||!/\d/.test(p)?'Парольде әріп те, сан да болуы керек':'';
const FL=new Map(),RL=new Map();
const hit=(k,max,ms)=>{const n=Date.now();let x=RL.get(k);if(!x||x.t<n)x={n:0,t:n+ms};x.n++;RL.set(k,x);return x.n>max};
const ip=req=>String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',')[0].trim();
const send=(res,c,o)=>{res.writeHead(c,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(o))};
const body=req=>new Promise((ok,no)=>{let d='';req.on('data',c=>{d+=c;if(d.length>5e4){no(Object.assign(new Error('Сұраныс тым үлкен'),{status:413}));req.destroy()}});req.on('end',()=>{try{ok(d?JSON.parse(d):{})}catch{no(Object.assign(new Error('Қате JSON'),{status:400}))}})});
const now=()=>new Date().toLocaleString('ru-RU',{timeZone:'Asia/Almaty'});
// ИИ көмекші
function fallback(q,u,rp){q=q.toLowerCase();
 if(/баға|құн|цена|стоим|price|қанша|сколько/.test(q))return SVC.map(s=>s[0]+': '+s[1]).join('\n');
 if(/уақыт|время|график|жұмыс іст|часы|hour/.test(q))return HOURS;
 if(/мекенжай|адрес|телефон|байланыс|контакт/.test(q))return CONTACT;
 if(/жөндеу|ремонт|мәртебе|статус|көлік|машин/.test(q))return u?(rp.length?rp.map(r=>`№${r.id} ${r.car}: ${r.work}, ${r.status}, ${r.cost.toLocaleString('ru-RU')} ₸`).join('\n'):'Жөндеу жазбасы жоқ.'):'Жөндеу мәртебесін көру үшін жүйеге кіріңіз.';
 return 'Мен қызметтер, бағалар, жұмыс уақыты және жөндеу мәртебесі туралы көмектесемін. (Толық ИИ режимі үшін серверге ANTHROPIC_API_KEY қойыңыз.)'}
async function chat(u,msgs){
 let m=(Array.isArray(msgs)?msgs:[]).filter(x=>x&&(x.role==='user'||x.role==='assistant')&&typeof x.content==='string'&&x.content.trim()).slice(-10).map(x=>({role:x.role,content:x.content.slice(0,1000)}));
 while(m.length&&m[0].role!=='user')m.shift();if(!m.length||m[m.length-1].role!=='user')fail(400,'Сұрақ бос');
 const rp=!u?[]:u.role==='client'?db.repairs.filter(r=>r.client===u.name):db.repairs;
 if(!KEY2&&!BASE)return fallback(m[m.length-1].content,u,rp);
 const sys=`Сен AutoGuard автосервисінің ИИ көмекшісісің. Пайдаланушы қай тілде жазса, сол тілде (қазақша, орысша, ағылшынша) қысқа және нақты жауап бер.
Қызметтер: ${SVC.map(s=>s.join(' — ')).join('; ')}. Бағалар «бастап» және жөндеуге дейін менеджермен келісіледі. Жұмыс уақыты: ${HOURS}. Байланыс: ${CONTACT}. Тегін диагностика күндері: 5 (жүріс бөлігі), 12 (тежегіш), 19 (аккумулятор, май), 26 (компьютерлік диагностика) желтоқсан 2026.
Ереже: құнды тек менеджер, мәртебені тек механик өзгертеді; сен ештеңені өзгерте алмайсың. Нақты баға мен мерзімді ойдан шығарма, білмесең менеджерге жолда. Көлік мәселесінде алдын ала ғана кеңес бер, қауіпті жағдайда (тежегіш, руль) сервиске келуді ұсын.
Пайдаланушы: ${u?`${u.name}, рөлі: ${u.role}`:'қонақ (кірмеген)'}.
${u?'Қолжетімді жөндеулер (JSON): '+JSON.stringify(rp.map(({id,client,car,work,status,cost})=>({id,client:u.role==='client'?undefined:client,car,work,status,cost}))):'Жөндеу мәліметтерін көрсету үшін жүйеге кіруді ұсын.'}`;
 if(BASE){
  const models=[process.env.AI_MODEL,process.env.AI_MODEL2].filter(Boolean),last=m[m.length-1].content,wait=()=>new Promise(z=>setTimeout(z,1500));
  for(const md of models)for(let t=0;t<2;t++){
   try{const r=await fetch(BASE.replace(/\/$/,'')+'/chat/completions',{method:'POST',headers:{'Authorization':'Bearer '+AKEY,'content-type':'application/json'},body:JSON.stringify({model:md,max_tokens:700,messages:[{role:'system',content:sys},...m]})});
    const j=await r.json().catch(()=>({}));
    if(r.ok){const x=String(j.choices&&j.choices[0]&&j.choices[0].message&&j.choices[0].message.content||'').trim();if(x)return x;break}
    console.error('AI error ('+md+'):',r.status,JSON.stringify(j).slice(0,200));
    if(![429,500,502,503,504].includes(r.status))break;await wait()}
   catch(e){console.error('AI error:',e.message);await wait()}}
  return fallback(last,u,rp)}
 const r=await fetch('https://api.anthropic.com/v1/messages',{method:'POST',headers:{'x-api-key':KEY2,'anthropic-version':'2023-06-01','content-type':'application/json'},body:JSON.stringify({model:MODEL,max_tokens:600,system:sys,messages:m})});
 const j=await r.json().catch(()=>({}));if(!r.ok){console.error('AI error',r.status,j&&j.error);fail(502,'ИИ уақытша қолжетімсіз, кейінірек қайталаңыз')}
 return (j.content||[]).filter(c=>c.type==='text').map(c=>c.text).join('').trim()||'Жауап табылмады.'}
// API
async function api(req,res,r){const M=req.method,u=authU(req),b=M==='GET'?{}:await body(req);let m;
 if(M==='POST'&&r==='register'){
  const em=String(b.email||'').trim().toLowerCase(),nm=String(b.name||'').trim().slice(0,80),ph=String(b.phone||'').trim();
  if(!mailOk(em))fail(400,'E-mail дұрыс емес');if(nm.length<3)fail(400,'Аты-жөніңізді толық енгізіңіз');if(!phOk(ph))fail(400,'Телефон нөмірі дұрыс емес');
  const e=pwErr(b.password);if(e)fail(400,e);if(db.users[em])fail(409,'Бұл e-mail бұрын тіркелген');
  const s=salt();db.users[em]={name:nm,phone:ph,role:'client',salt:s,h:hash(b.password,s)};save();
  return send(res,200,{token:sign(em,14*864e5),user:pub({...db.users[em],email:em})})}
 if(M==='POST'&&r==='login'){
  const em=String(b.email||'').trim().toLowerCase(),f=FL.get(em)||{n:0,t:0},a=db.users[em];
  if(f.t>Date.now())fail(429,'Тым көп қате әрекет. '+Math.ceil((f.t-Date.now())/1000)+' секундтан кейін қайталаңыз');
  if(!a||typeof b.password!=='string'||hash(b.password,a.salt)!==a.h){f.n++;if(f.n>=5){f.t=Date.now()+6e4;f.n=0}FL.set(em,f);fail(401,'E-mail немесе пароль қате'+(f.n?'. Қалған әрекет: '+(5-f.n):''))}
  FL.delete(em);return send(res,200,{token:sign(em,b.remember?14*864e5:2*36e5),user:pub({...a,email:em})})}
 if(M==='POST'&&r==='reset'){
  const em=String(b.email||'').trim().toLowerCase(),a=db.users[em],e=pwErr(b.password);
  if(hit('rs'+ip(req),10,36e5))fail(429,'Тым көп әрекет');if(e)fail(400,e);
  if(!a||dg(a.phone)!==dg(b.phone))fail(400,'E-mail немесе телефон тіркелген деректерге сәйкес келмейді');
  a.salt=salt();a.h=hash(b.password,a.salt);save();return send(res,200,{ok:1})}
 if(M==='POST'&&r==='subscribe'){const em=String(b.email||'').trim().toLowerCase();if(!mailOk(em))fail(400,'E-mail дұрыс емес');if(!db.subs.includes(em)){db.subs.push(em);save()}return send(res,200,{ok:1})}
 if(M==='POST'&&r==='chat'){if(hit('ch'+ip(req),20,6e4))fail(429,'Тым жиі сұрайсыз, бір минут күтіңіз');return send(res,200,{reply:await chat(u,b.messages)})}
 if(!u)fail(401,'Алдымен жүйеге кіріңіз');
 if(M==='GET'&&r==='me')return send(res,200,{user:pub(u),exp:u.exp});
 if(M==='GET'&&r==='repairs')return send(res,200,{repairs:u.role==='client'?db.repairs.filter(x=>x.client===u.name):db.repairs});
 if(M==='GET'&&r==='audit'){need(u,'manager','аудит журналын тек менеджер көреді');return send(res,200,{audit:db.audit})}
 if(M==='POST'&&r==='password'){const e=pwErr(b.password);if(hash(String(b.old||''),u.salt)!==u.h)fail(400,'Ескі пароль қате');if(e)fail(400,e);
  const a=db.users[u.email];a.salt=salt();a.h=hash(b.password,a.salt);save();return send(res,200,{ok:1})}
 if(M==='PATCH'&&(m=r.match(/^repairs\/(\d+)\/(status|cost)$/))){
  const x=db.repairs.find(z=>z.id===+m[1]);if(!x)fail(404,'Жөндеу табылмады');
  if(m[2]==='status'){need(u,'mechanic','мәртебені тек механик өзгерте алады.');if(!ST.includes(b.status))fail(400,'Мәртебе дұрыс емес');x.status=b.status}
  else{need(u,'manager','жөндеу құнын тек менеджер өзгерте алады.');const v=b.cost;if(typeof v!=='number'||!isFinite(v)||v<0||v>1e9)fail(400,'Құн теріс емес сан болуы керек');
   if(v===x.cost)fail(400,'Құн өзгерген жоқ.');db.audit.push({id:db.audit.length+1,rid:x.id,o:x.cost,n:v,by:u.email,at:now()});x.cost=v}
  save();return send(res,200,{ok:1})}
 fail(404,'Табылмады')}
const MT={'.html':'text/html; charset=utf-8','.js':'text/javascript','.webmanifest':'application/manifest+json','.png':'image/png','.svg':'image/svg+xml'};
const server=http.createServer(async(req,res)=>{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');
 if(CORS_ORIGIN){res.setHeader('Access-Control-Allow-Origin',CORS_ORIGIN);res.setHeader('Access-Control-Allow-Headers','Content-Type,Authorization');res.setHeader('Access-Control-Allow-Methods','GET,POST,PATCH,OPTIONS');if(req.method==='OPTIONS'){res.writeHead(204);return res.end()}}
 try{let p=decodeURIComponent(new URL(req.url,'http://x').pathname);
  if(p.startsWith('/api/'))return await api(req,res,p.slice(5));
  if(p==='/')p='/index.html';const f=path.join(PUB,path.normalize(p));if(!f.startsWith(PUB+path.sep))fail(403,'Тыйым салынған');
  fs.readFile(f,(e,d)=>{if(e)return send(res,404,{error:'Табылмады'});res.writeHead(200,{'Content-Type':MT[path.extname(f)]||'application/octet-stream','Cache-Control':p==='/sw.js'?'no-cache':'public, max-age=300'});res.end(d)})
 }catch(e){if(!e.status)console.error(e);if(!res.headersSent)send(res,e.status||500,{error:e.status?e.message:'Сервер қатесі'})}});
server.listen(PORT,()=>console.log('AutoGuard: http://localhost:'+PORT+(BASE?'  (ИИ: '+BASE+', модель: '+process.env.AI_MODEL+')':KEY2?'  (ИИ: Claude қосулы)':'  (ИИ: қарапайым режим)')));
