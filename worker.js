// ZE SITES PRO — Worker de publicação individual (Cloudflare Workers + D1)
// Binding esperado: DB (D1). Sem imports externos, sem segredos no código.
// Rotas: / (landing), /app (cadastro/login/criar/publicar/editar),
//        /s/:slug (site público do cliente), /api/* (JSON)

const ZE_WHATSAPP = "5533997112701"; // atendimento oficial +55 33 99711-2701
const MAX_SITES = 3;
const LOGIN_MAX = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const SESSION_DAYS = 30;
const RESERVED = new Set(["app","api","s","admin","login","cadastro","www","ze-sitespro","zesitespro","suporte","ajuda","pixie","static","assets","favicon.ico","robots.txt"]);

// ---------- util ----------
export function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
export function validSlug(s){return typeof s==="string"&&/^[a-z0-9][a-z0-9-]{2,39}$/.test(s)&&!s.endsWith("-")&&!RESERVED.has(s);}
export function slugify(name){return String(name||"").normalize("NFD").replace(/[\u0300-\u036f]/g,"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"").slice(0,40);}
export function cleanWhats(v){let d=String(v||"").replace(/\D/g,"");if(d.length===10||d.length===11)d="55"+d;if(d.length===12&&d.startsWith("55"))d=d.slice(0,4)+"9"+d.slice(4);return /^55\d{11}$/.test(d)?d:"";}
export function validColor(c){return /^#[0-9a-fA-F]{6}$/.test(String(c||""))?c:"#16a34a";}
const MODELS=["moderno","restaurante","loja","servicos"];
export function validModel(m){return MODELS.includes(m)?m:"moderno";}
function hex(buf){return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");}
function unhex(h){const a=new Uint8Array(h.length/2);for(let i=0;i<a.length;i++)a[i]=parseInt(h.substr(i*2,2),16);return a;}
async function pbkdf2(password,saltHex){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:unhex(saltHex),iterations:100000,hash:"SHA-256"},key,256);
  return hex(bits);
}
async function sha256(s){return hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));}
function randHex(n){return hex(crypto.getRandomValues(new Uint8Array(n)));}
function timingSafeEq(a,b){if(a.length!==b.length)return false;let r=0;for(let i=0;i<a.length;i++)r|=a.charCodeAt(i)^b.charCodeAt(i);return r===0;}

// ---------- banco ----------
const SCHEMA=[
`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,pass_hash TEXT NOT NULL,salt TEXT NOT NULL,created_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,slug TEXT UNIQUE NOT NULL,name TEXT NOT NULL,category TEXT NOT NULL DEFAULT '',description TEXT NOT NULL DEFAULT '',services TEXT NOT NULL DEFAULT '',whatsapp TEXT NOT NULL DEFAULT '',color TEXT NOT NULL DEFAULT '#16a34a',model TEXT NOT NULL DEFAULT 'moderno',published INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS login_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT NOT NULL,ip TEXT NOT NULL,ts INTEGER NOT NULL)`,
`CREATE INDEX IF NOT EXISTS idx_projects_user ON projects(user_id)`,
`CREATE INDEX IF NOT EXISTS idx_attempts ON login_attempts(email,ts)`];
let schemaReady=false;
async function ensureSchema(db){if(schemaReady)return;for(const q of SCHEMA)await db.prepare(q).run();schemaReady=true;}

// ---------- http ----------
const SEC={"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; img-src 'self' data: https:"};
function html(body,status=200,extra={}){return new Response(body,{status,headers:{"Content-Type":"text/html; charset=utf-8",...SEC,...extra}});}
function json(obj,status=200,extra={}){return new Response(JSON.stringify(obj),{status,headers:{"Content-Type":"application/json; charset=utf-8",...SEC,...extra}});}
function cookieToken(req){const m=(req.headers.get("Cookie")||"").match(/(?:^|;\s*)sess=([a-f0-9]{64})/);return m?m[1]:null;}
async function currentUser(req,db){
  const t=cookieToken(req);if(!t)return null;
  const row=await db.prepare("SELECT u.id,u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(await sha256(t),Date.now()).first();
  return row||null;
}
async function makeSession(db,userId){
  const token=randHex(32);
  await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await sha256(token),userId,Date.now()+SESSION_DAYS*864e5).run();
  return `sess=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS*86400}`;
}

// ---------- páginas ----------
function page(title,body){return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>body{font-family:system-ui,sans-serif;margin:0;background:#0b0f14;color:#e5e7eb}main{max-width:760px;margin:0 auto;padding:32px 20px}a{color:#4ade80}.btn{display:inline-block;background:#16a34a;color:#fff;padding:12px 22px;border-radius:10px;text-decoration:none;font-weight:700;border:0;cursor:pointer}input,select,textarea{width:100%;padding:11px;margin:6px 0 14px;border-radius:8px;border:1px solid #334155;background:#111827;color:#e5e7eb;box-sizing:border-box}label{font-size:14px;color:#94a3b8}.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:20px;margin:16px 0}.err{color:#f87171}.ok{color:#4ade80}footer{padding:24px;text-align:center;color:#64748b;font-size:14px}</style></head><body><main>${body}</main><footer>ZE SITES PRO · Atendimento: <a href="https://wa.me/${ZE_WHATSAPP}" target="_blank" rel="noopener">WhatsApp +55 33 99711-2701</a></footer></body></html>`;}

function landing(){return page("ZE SITES PRO — Crie o site do seu negócio",`
<h1>ZE SITES PRO</h1>
<p>Crie o site profissional do seu negócio, publique e receba um endereço público só seu — editável quando quiser, sem perder o link.</p>
<div class="card"><h2>Como funciona</h2><ol><li>Cadastre-se grátis</li><li>Preencha nome, serviços e WhatsApp</li><li>Publique e compartilhe seu endereço</li></ol>
<p><a class="btn" href="/app">Criar meu site</a></p></div>
<p>Dúvidas? Fale com a gente no <a href="https://wa.me/${ZE_WHATSAPP}?text=${encodeURIComponent("Olá! Quero saber mais sobre a ZE SITES PRO.")}" target="_blank" rel="noopener">WhatsApp</a>.</p>`);}

function appPage(){return page("ZE SITES PRO — Minha conta",`
<h1>Minha conta</h1><p id="msg"></p>
<div id="auth" class="card">
<h2>Entrar / Cadastrar</h2>
<label>E-mail<input id="email" type="email" autocomplete="email"></label>
<label>Senha<input id="password" type="password" autocomplete="current-password"></label>
<button class="btn" onclick="auth('/api/login')">Entrar</button>
<button class="btn" onclick="auth('/api/register')">Cadastrar</button>
</div>
<div id="panel" style="display:none">
<p id="who"></p><button class="btn" onclick="logout()">Sair</button>
<div class="card"><h2>Meus sites</h2><div id="list"></div></div>
<div class="card"><h2>Criar / editar site</h2>
<input type="hidden" id="pid">
<label>Nome do negócio<input id="name"></label>
<label>Endereço (slug) — ex.: minha-pizzaria<input id="slug"></label>
<label>Categoria<input id="category" placeholder="Pizzaria, barbearia, loja..."></label>
<label>Descrição<textarea id="description" rows="3"></textarea></label>
<label>Serviços (um por linha)<textarea id="services" rows="4"></textarea></label>
<label>WhatsApp do negócio<input id="whatsapp" placeholder="33 99711-2701"></label>
<label>Cor principal<input id="color" type="color" value="#16a34a"></label>
<label>Modelo<select id="model"><option>moderno</option><option>restaurante</option><option>loja</option><option>servicos</option></select></label>
<button class="btn" onclick="save()">Publicar / salvar</button>
<button class="btn" onclick="resetForm()">Novo site</button>
</div></div>
<script>
const $=id=>document.getElementById(id);
function msg(t,ok){$("msg").textContent=t;$("msg").className=ok?"ok":"err";}
async function api(path,opts){const r=await fetch(path,{headers:{"Content-Type":"application/json"},...opts});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||"Erro");return d;}
async function auth(path){try{await api(path,{method:"POST",body:JSON.stringify({email:$("email").value,password:$("password").value})});msg("Bem-vindo!",1);load();}catch(e){msg(e.message);}}
async function logout(){await api("/api/logout",{method:"POST"});location.reload();}
async function load(){try{const me=await api("/api/me");$("auth").style.display="none";$("panel").style.display="block";$("who").textContent="Olá, "+me.email;
const ps=await api("/api/projects");$("list").innerHTML=ps.projects.length?ps.projects.map(p=>'<p><a href="/s/'+p.slug+'" target="_blank">/s/'+p.slug+'</a> — '+p.name.replace(/</g,"&lt;")+' <button onclick="edit('+p.id+')">Editar</button> <button onclick="del('+p.id+')">Apagar</button></p>').join(""):"<p>Nenhum site ainda.</p>";window._ps=ps.projects;}catch(e){}}
function edit(id){const p=window._ps.find(x=>x.id===id);if(!p)return;$("pid").value=p.id;$("name").value=p.name;$("slug").value=p.slug;$("category").value=p.category;$("description").value=p.description;$("services").value=p.services;$("whatsapp").value=p.whatsapp;$("color").value=p.color;$("model").value=p.model;window.scrollTo(0,document.body.scrollHeight);}
function resetForm(){["pid","name","slug","category","description","services","whatsapp"].forEach(i=>$(i).value="");}
async function save(){const body={name:$("name").value,slug:$("slug").value,category:$("category").value,description:$("description").value,services:$("services").value,whatsapp:$("whatsapp").value,color:$("color").value,model:$("model").value};
try{const id=$("pid").value;const d=await api(id?"/api/projects/"+id:"/api/projects",{method:id?"PUT":"POST",body:JSON.stringify(body)});msg("Publicado: /s/"+d.slug,1);load();}catch(e){msg(e.message);}}
async function del(id){if(!confirm("Apagar este site?"))return;await api("/api/projects/"+id,{method:"DELETE"});load();}
load();
</script>`);}

// ---------- site público do cliente (premium cinematográfico) ----------
function hexRgb(h){const n=parseInt(h.slice(1),16);return[(n>>16)&255,(n>>8)&255,n&255];}
function mix(h,target,t){const a=hexRgb(h),b=hexRgb(target);return"#"+a.map((v,i)=>Math.round(v+(b[i]-v)*t).toString(16).padStart(2,"0")).join("");}
function rgba(h,a){const[r,g,b]=hexRgb(h);return`rgba(${r},${g},${b},${a})`;}
function onColor(h){const[r,g,b]=hexRgb(h);return(0.299*r+0.587*g+0.114*b)>150?"#141414":"#ffffff";}
function fmtWhats(d){return d?`+55 ${d.slice(2,4)} ${d.slice(4,9)}-${d.slice(9)}`:"";}

const THEMES={
  moderno:{display:"Sora",body:"Inter",bg:"#0a0a0b",ink:"#fafafa",surface:"#151517",muted:"#a7a7ad",line:"rgba(255,255,255,.12)",radius:"20px",kicker:"Bem-vindo",servicesTitle:"O que fazemos",servicesKicker:"Serviços",cta:"Chamar no WhatsApp",light:false},
  restaurante:{display:"Fraunces",body:"Inter",bg:"#161009",ink:"#f8efe1",surface:"#211810",muted:"#cdb99c",line:"rgba(248,239,225,.14)",radius:"18px",kicker:"Sabor que chama pelo nome",servicesTitle:"Nosso cardápio",servicesKicker:"Cardápio",cta:"Pedir pelo WhatsApp",light:false},
  loja:{display:"Archivo",body:"Inter",bg:"#f5f1ea",ink:"#171310",surface:"#ffffff",muted:"#6f6455",line:"rgba(23,19,16,.14)",radius:"8px",kicker:"Novidades pra você",servicesTitle:"Nossos produtos",servicesKicker:"Vitrine",cta:"Comprar pelo WhatsApp",light:true},
  servicos:{display:"Space Grotesk",body:"Inter",bg:"#0b0d0c",ink:"#f2f4f1",surface:"#141816",muted:"#a3ada5",line:"rgba(242,244,241,.12)",radius:"14px",kicker:"Atendimento direto",servicesTitle:"Nossos serviços",servicesKicker:"Serviços",cta:"Agendar pelo WhatsApp",light:false},
};

export function renderSite(p,pageUrl=""){
  const color=validColor(p.color),model=validModel(p.model||p.template),th=THEMES[model];
  const name=String(p.name||"").trim()||"Meu negócio";
  const category=String(p.category||"").trim();
  const description=String(p.description||"").trim();
  const services=String(p.services||"").split(/[\n;,]+/).map(s=>s.trim()).filter(Boolean).slice(0,30);
  const wa=cleanWhats(p.whatsapp);
  const dark=mix(color,"#000000",.45),deep=mix(color,"#000000",.72),soft=mix(color,"#ffffff",.78),on=onColor(color);
  const initial=esc((name.replace(/[^\p{L}\p{N}]/gu,"")[0]||"Z").toUpperCase());
  const waLink=(text)=>`https://wa.me/${wa}?text=${encodeURIComponent(text)}`;
  const mainWa=wa?waLink(`Olá! Vi o site de ${name} e quero mais informações.`):"";
  const ctaBtn=(cls,label)=>wa
    ?`<a class="${cls}" href="${esc(mainWa)}" target="_blank" rel="noopener">${label}<span aria-hidden="true">↗</span></a>`
    :`<a class="${cls}" href="#contato">${label}<span aria-hidden="true">↓</span></a>`;
  const descMeta=(description||`${name}${category?" — "+category:""}. Fale pelo WhatsApp.`).slice(0,160);
  const words=name.split(/\s+/).map((w,i)=>`<span class="w" style="animation-delay:${(0.15+i*0.12).toFixed(2)}s">${esc(w)}</span>`).join(" ");
  const marqueeItems=(services.length?services:[category||name]).concat([name]);
  const marquee=marqueeItems.map(s=>`<span>${esc(s)}</span><i aria-hidden="true">✦</i>`).join("");
  const serviceCards=services.length?services.map((s,i)=>{
      const href=wa?esc(waLink(`Olá! Vi o site de ${name} e quero saber mais sobre: ${s}`)):"#contato";
      const attrs=wa?' target="_blank" rel="noopener"':"";
      return `<a class="svc rv" style="transition-delay:${(i%6)*70}ms" href="${href}"${attrs}><span class="svc-num">${String(i+1).padStart(2,"0")}</span><span class="svc-name">${esc(s)}</span><span class="svc-go" aria-hidden="true">↗</span></a>`;
    }).join("")
    :`<div class="svc-empty rv"><p>Chame no WhatsApp e conte o que você precisa — a equipe de ${esc(name)} responde por lá.</p>${ctaBtn("btn",th.cta)}</div>`;
  const fontDisplay=th.display.replace(/ /g,"+");
  const fontHref=`https://fonts.googleapis.com/css2?family=${fontDisplay}:wght@500;700;800&family=${th.body}:wght@400;500;600;700&display=swap`;
  const steps=model==="restaurante"
    ?[["Chame no WhatsApp","Toque em um botão desta página e fale direto com a casa."],["Faça seu pedido","Conte o que você quer e combine os detalhes na conversa."],["Pronto","A confirmação chega no seu WhatsApp, sem aplicativo no meio."]]
    :model==="loja"
    ?[["Chame no WhatsApp","Toque em um botão desta página e fale direto com a loja."],["Escolha o seu","Tire dúvidas e combine os detalhes na conversa."],["Pronto","A confirmação chega no seu WhatsApp, sem aplicativo no meio."]]
    :[["Chame no WhatsApp","Toque em um botão desta página e fale direto com a equipe."],["Conte o que precisa","Explique o que você procura e combine os detalhes na conversa."],["Pronto","A confirmação chega no seu WhatsApp, sem aplicativo no meio."]];
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>${esc(name)}${category?" — "+esc(category):""}</title>
<meta name="description" content="${esc(descMeta)}">
<meta property="og:type" content="website">
<meta property="og:title" content="${esc(name)}${category?" — "+esc(category):""}">
<meta property="og:description" content="${esc(descMeta)}">
<meta property="og:locale" content="pt_BR">
${pageUrl?`<meta property="og:url" content="${esc(pageUrl)}"><link rel="canonical" href="${esc(pageUrl)}">`:""}
<meta name="theme-color" content="${deep}">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="${fontHref}" rel="stylesheet">
<script>document.documentElement.classList.add("js")</script>
<style>
:root{--c:${color};--dark:${dark};--deep:${deep};--soft:${soft};--on:${on};--bg:${th.bg};--ink:${th.ink};--surface:${th.surface};--muted:${th.muted};--line:${th.line};--radius:${th.radius};--fd:"${th.display}",system-ui,sans-serif;--fb:"${th.body}",system-ui,sans-serif}
*{box-sizing:border-box;margin:0}html{scroll-behavior:smooth}body{font-family:var(--fb);background:var(--bg);color:var(--ink);line-height:1.6;overflow-x:hidden;-webkit-font-smoothing:antialiased}
a{color:inherit}section{scroll-margin-top:84px}.wrap{max-width:1120px;margin:0 auto;padding:0 22px}
h1,h2,h3{font-family:var(--fd);line-height:1.04;letter-spacing:-.02em}
.kicker{text-transform:uppercase;letter-spacing:.32em;font-size:11px;font-weight:700;color:var(--c)}
.btn{display:inline-flex;align-items:center;gap:10px;background:var(--c);color:var(--on);padding:16px 30px;border-radius:999px;text-decoration:none;font-weight:700;font-size:16px;box-shadow:0 18px 44px ${rgba(color,.42)};transition:transform .25s,box-shadow .25s}
.btn:hover{transform:translateY(-3px);box-shadow:0 26px 54px ${rgba(color,.5)}}
.btn-ghost{display:inline-flex;align-items:center;gap:10px;padding:15px 28px;border-radius:999px;text-decoration:none;font-weight:600;border:1px solid rgba(255,255,255,.35);color:#fff;background:rgba(255,255,255,.06);backdrop-filter:blur(8px);transition:transform .25s,background .25s}
.btn-ghost:hover{transform:translateY(-3px);background:rgba(255,255,255,.14)}
/* menu */
nav{position:fixed;inset:0 0 auto;z-index:50;transition:background .3s,box-shadow .3s}
nav.scrolled{background:${th.light?"rgba(245,241,234,.88)":"rgba(10,10,11,.72)"};backdrop-filter:blur(14px);box-shadow:0 1px 0 var(--line)}
nav.scrolled .brand,nav.scrolled .nav-links a{color:var(--ink)}
.nav-in{max-width:1120px;margin:0 auto;padding:14px 22px;display:flex;align-items:center;gap:22px}
.brand{display:flex;align-items:center;gap:11px;text-decoration:none;color:#fff;font-family:var(--fd);font-weight:800;font-size:17px;min-width:0}
.brand b{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.mono{flex:none;width:38px;height:38px;border-radius:11px;display:grid;place-items:center;background:var(--c);color:var(--on);font-family:var(--fd);font-weight:800;font-size:19px;box-shadow:0 10px 26px ${rgba(color,.5)}}
.nav-links{margin-left:auto;display:flex;align-items:center;gap:26px}
.nav-links a{color:rgba(255,255,255,.88);text-decoration:none;font-size:14.5px;font-weight:600}
.nav-links a:hover{color:var(--c)}
.nav-cta{background:var(--c)!important;color:var(--on)!important;padding:10px 20px;border-radius:999px}
@media(max-width:640px){.nav-links a:not(.nav-cta){display:none}.brand b{max-width:46vw}}
/* hero */
.hero{position:relative;min-height:100svh;display:flex;align-items:center;color:#fff;overflow:hidden;background:radial-gradient(1100px 620px at 82% -10%,${rgba(color,.55)},transparent 62%),radial-gradient(820px 560px at -12% 88%,${rgba(color,.34)},transparent 60%),linear-gradient(160deg,${deep} 0%,#0b0b0c 58%,#060607 100%)}
.hero::before{content:"";position:absolute;inset:0;background:repeating-linear-gradient(0deg,rgba(255,255,255,.028) 0 1px,transparent 1px 72px),repeating-linear-gradient(90deg,rgba(255,255,255,.028) 0 1px,transparent 1px 72px);mask-image:radial-gradient(80% 70% at 50% 42%,#000,transparent)}
.hero::after{content:"";position:absolute;inset:auto 0 0;height:180px;background:linear-gradient(transparent,var(--bg))}
.orb{position:absolute;border-radius:50%;filter:blur(2px);pointer-events:none;will-change:transform}
.orb1{width:520px;height:520px;right:-150px;top:-170px;background:radial-gradient(circle at 34% 32%,${rgba(color,.85)},${rgba(color,.12)} 58%,transparent 72%);animation:float 9s ease-in-out infinite}
.orb2{width:300px;height:300px;left:-110px;bottom:6%;background:radial-gradient(circle at 36% 34%,${rgba(soft,.5)},transparent 68%);animation:float 12s ease-in-out infinite reverse}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-26px)}}
.hero-in{position:relative;z-index:2;width:100%;max-width:1120px;margin:0 auto;padding:128px 22px 96px;display:grid;grid-template-columns:1.25fr .75fr;gap:44px;align-items:center}
@media(max-width:860px){.hero-in{grid-template-columns:1fr;padding-top:112px}}
.hero .kicker{color:${soft}}
.hero h1{font-size:clamp(46px,9.5vw,104px);font-weight:800;margin:18px 0 20px;text-wrap:balance}
${model==="restaurante"?".hero h1{font-style:italic;font-weight:700}":""}
${model==="loja"?".hero h1{text-transform:uppercase}":""}
.hero h1 .w{display:inline-block;animation:rise .9s cubic-bezier(.2,.8,.2,1) both}
@keyframes rise{from{opacity:0;transform:translateY(46px) rotateX(38deg)}to{opacity:1;transform:none}}
.hero-sub{font-size:clamp(16.5px,2.4vw,20px);color:rgba(255,255,255,.82);max-width:34em;animation:rise .9s .45s cubic-bezier(.2,.8,.2,1) both}
.hero-ctas{display:flex;flex-wrap:wrap;gap:14px;margin-top:36px;animation:rise .9s .6s cubic-bezier(.2,.8,.2,1) both}
.hero-card{position:relative;aspect-ratio:4/5;max-height:520px;border-radius:26px;padding:30px;display:flex;flex-direction:column;justify-content:space-between;background:linear-gradient(155deg,rgba(255,255,255,.14),rgba(255,255,255,.03) 55%);border:1px solid rgba(255,255,255,.22);backdrop-filter:blur(14px);transform:perspective(1100px) rotateX(var(--rx,0deg)) rotateY(var(--ry,0deg));transform-style:preserve-3d;transition:transform .18s ease-out;box-shadow:0 44px 90px rgba(0,0,0,.5);animation:cardIn 1.1s .35s cubic-bezier(.2,.8,.2,1) both;overflow:hidden}
@keyframes cardIn{from{opacity:0;transform:perspective(1100px) translateY(56px) rotateY(-14deg)}to{opacity:1}}
.hero-card::before{content:"";position:absolute;width:340px;height:340px;border-radius:50%;right:-120px;top:-120px;background:radial-gradient(circle,${rgba(color,.75)},transparent 66%)}
.hero-card .big{position:relative;font-family:var(--fd);font-size:clamp(120px,20vw,190px);font-weight:800;line-height:.9;color:#fff;transform:translateZ(56px);text-shadow:0 30px 60px rgba(0,0,0,.45)}
.hero-card .meta{position:relative;transform:translateZ(38px)}
.hero-card .meta b{font-family:var(--fd);font-size:22px;display:block}
.hero-card .meta span{color:rgba(255,255,255,.75);font-size:14.5px}
.ring{position:absolute;border:1px solid ${rgba(color,.55)};border-radius:50%;right:-70px;bottom:-70px;width:230px;height:230px;transform:translateZ(20px)}
.scroll-hint{position:absolute;z-index:3;left:50%;bottom:26px;transform:translateX(-50%);color:rgba(255,255,255,.65);font-size:11px;letter-spacing:.3em;text-transform:uppercase;text-align:center}
.scroll-hint::after{content:"";display:block;width:1px;height:38px;margin:9px auto 0;background:linear-gradient(rgba(255,255,255,.7),transparent);animation:drip 1.9s ease-in-out infinite}
@keyframes drip{0%{transform:scaleY(0);transform-origin:top}55%{transform:scaleY(1);transform-origin:top}56%{transform-origin:bottom}100%{transform:scaleY(0);transform-origin:bottom}}
/* marquee */
.marquee{overflow:hidden;border-block:1px solid var(--line);padding:17px 0;background:var(--surface)}
.marquee-track{display:flex;gap:34px;width:max-content;animation:slide 30s linear infinite;font-family:var(--fd);font-weight:700;font-size:17px;white-space:nowrap}
.marquee-track i{color:var(--c);font-style:normal}
@keyframes slide{to{transform:translateX(-50%)}}
/* seções */
.sec{padding:104px 0}
.sec h2{font-size:clamp(34px,5.6vw,58px);font-weight:800;margin:14px 0 16px;text-wrap:balance}
.sec .lead{color:var(--muted);font-size:17.5px;max-width:38em}
.svc-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(258px,1fr));gap:16px;margin-top:48px}
${model==="restaurante"?".svc-grid{grid-template-columns:1fr;gap:0}":""}
.svc{display:flex;align-items:center;gap:18px;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:26px 24px;text-decoration:none;transition:transform .3s,border-color .3s,box-shadow .3s}
${model==="restaurante"?".svc{background:transparent;border:0;border-bottom:1px dashed var(--line);border-radius:0;padding:24px 6px}":""}
.svc:hover{transform:translateY(-5px);border-color:${rgba(color,.65)};box-shadow:0 24px 48px rgba(0,0,0,.22)}
.svc-num{font-family:var(--fd);font-weight:800;color:var(--c);font-size:15px}
.svc-name{font-family:var(--fd);font-weight:700;font-size:20px;flex:1}
.svc-go{width:38px;height:38px;flex:none;display:grid;place-items:center;border-radius:50%;border:1px solid var(--line);transition:background .3s,color .3s}
.svc:hover .svc-go{background:var(--c);color:var(--on)}
.svc-empty{margin-top:44px;background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:34px;display:flex;flex-wrap:wrap;gap:22px;align-items:center;justify-content:space-between}
.svc-empty p{max-width:30em;color:var(--muted);font-size:17px}
.about{display:grid;grid-template-columns:.85fr 1.15fr;gap:54px;align-items:center}
@media(max-width:860px){.about{grid-template-columns:1fr}}
.about-art{position:relative;aspect-ratio:1;border-radius:26px;overflow:hidden;background:radial-gradient(420px 320px at 78% 12%,${rgba(color,.8)},transparent 64%),linear-gradient(150deg,${dark},#0b0b0c 78%);display:grid;place-items:center;color:#fff}
.about-art span{font-family:var(--fd);font-size:clamp(150px,26vw,240px);font-weight:800;line-height:1;text-shadow:0 36px 70px rgba(0,0,0,.5)}
.about-art::after{content:"";position:absolute;inset:18px;border:1px solid rgba(255,255,255,.24);border-radius:18px}
.about p.big{font-size:clamp(20px,3vw,27px);line-height:1.45;font-weight:500}
.chip{display:inline-block;margin-top:26px;padding:9px 18px;border:1px solid var(--line);border-radius:999px;font-size:14px;font-weight:600;color:var(--muted)}
.steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin-top:48px}
.step{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:32px 28px}
.step b{font-family:var(--fd);font-size:44px;font-weight:800;color:transparent;-webkit-text-stroke:1.6px var(--c);display:block;line-height:1}
.step h3{font-size:21px;margin:18px 0 8px}.step p{color:var(--muted)}
.contact{position:relative;overflow:hidden;border-radius:30px;padding:clamp(42px,7vw,76px);color:#fff;background:radial-gradient(720px 420px at 88% -18%,${rgba(color,.85)},transparent 62%),linear-gradient(150deg,${deep},#09090a 80%)}
.contact h2{font-size:clamp(34px,6vw,62px);max-width:14em}
.contact p{color:rgba(255,255,255,.8);margin:16px 0 34px;font-size:17.5px;max-width:34em}
.contact .num{display:block;margin-top:22px;color:rgba(255,255,255,.72);font-weight:600;letter-spacing:.04em}
footer{padding:44px 22px 110px;text-align:center;color:var(--muted);font-size:14px;border-top:1px solid var(--line)}
footer a{color:var(--c);text-decoration:none;font-weight:600}
.wa-float{position:fixed;right:20px;bottom:20px;z-index:60;width:62px;height:62px;border-radius:50%;display:grid;place-items:center;background:#22c55e;color:#fff;box-shadow:0 18px 40px rgba(34,197,94,.45);transition:transform .25s}
.wa-float:hover{transform:scale(1.08)}
.wa-float::before{content:"";position:absolute;inset:0;border-radius:50%;background:rgba(34,197,94,.45);animation:pulse 2.2s ease-out infinite;z-index:-1}
@keyframes pulse{from{transform:scale(1);opacity:1}to{transform:scale(1.55);opacity:0}}
.wa-float svg{width:31px;height:31px;fill:currentColor}
html.js .rv{opacity:0;transform:translateY(34px);transition:opacity .8s cubic-bezier(.2,.8,.2,1),transform .8s cubic-bezier(.2,.8,.2,1)}
html.js .rv.in{opacity:1;transform:none}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.001s!important;transition-duration:.001s!important}html{scroll-behavior:auto}html.js .rv{opacity:1;transform:none}}
</style></head><body>
<nav id="nav"><div class="nav-in">
<a class="brand" href="#inicio"><span class="mono" aria-hidden="true">${initial}</span><b>${esc(name)}</b></a>
<div class="nav-links"><a href="#servicos">${th.servicesKicker}</a><a href="#sobre">Sobre</a><a href="#contato">Contato</a>${wa?`<a class="nav-cta" href="${esc(mainWa)}" target="_blank" rel="noopener">WhatsApp</a>`:`<a class="nav-cta" href="#contato">Falar agora</a>`}</div>
</div></nav>

<header class="hero" id="inicio">
<div class="orb orb1" data-parallax="0.06"></div><div class="orb orb2" data-parallax="-0.04"></div>
<div class="hero-in">
<div>
<p class="kicker">${esc(category||th.kicker)}</p>
<h1>${words}</h1>
<p class="hero-sub">${esc(description||`${category?category+" — ":""}fale direto pelo WhatsApp e tire suas dúvidas sem intermediário.`)}</p>
<div class="hero-ctas">${ctaBtn("btn",th.cta)}<a class="btn-ghost" href="#servicos">Ver ${th.servicesKicker.toLowerCase()}</a></div>
</div>
<div class="hero-card" id="tilt" aria-hidden="true">
<div class="big">${initial}</div><div class="ring"></div>
<div class="meta"><b>${esc(name)}</b><span>${esc(category||"Atendimento pelo WhatsApp")}</span></div>
</div>
</div>
<div class="scroll-hint">Role</div>
</header>

<div class="marquee" aria-hidden="true"><div class="marquee-track">${marquee}${marquee}</div></div>

<section class="sec" id="servicos"><div class="wrap">
<p class="kicker rv">${th.servicesKicker}</p>
<h2 class="rv">${th.servicesTitle}</h2>
<p class="lead rv">Toque em um item para falar direto no WhatsApp${services.length?" sobre ele":""}.</p>
<div class="svc-grid">${serviceCards}</div>
</div></section>

<section class="sec" id="sobre" style="padding-top:20px"><div class="wrap about">
<div class="about-art rv" aria-hidden="true"><span>${initial}</span></div>
<div>
<p class="kicker rv">Sobre</p>
<h2 class="rv">${esc(name)}</h2>
<p class="big rv">${esc(description||`${name}${category?" é "+category.toLowerCase():""} e atende direto pelo WhatsApp. Chame e conte o que você precisa.`)}</p>
${category?`<span class="chip rv">${esc(category)}</span>`:""}
</div>
</div></section>

<section class="sec" id="como-funciona" style="padding-top:20px"><div class="wrap">
<p class="kicker rv">Como funciona</p>
<h2 class="rv">Simples, direto no seu WhatsApp</h2>
<div class="steps">${steps.map((s,i)=>`<div class="step rv" style="transition-delay:${i*90}ms"><b>0${i+1}</b><h3>${s[0]}</h3><p>${s[1]}</p></div>`).join("")}</div>
</div></section>

<section class="sec" id="contato" style="padding-top:20px"><div class="wrap">
<div class="contact rv">
<p class="kicker" style="color:${soft}">Contato</p>
<h2>Fale com ${esc(name)} agora</h2>
<p>${wa?"Um toque e você cai direto na conversa, sem cadastro e sem aplicativo no meio.":"Chame pelo canal de atendimento e conte o que você precisa."}</p>
${ctaBtn("btn",th.cta)}
${wa?`<span class="num">WhatsApp ${fmtWhats(wa)}</span>`:""}
</div>
</div></section>

<footer><p><strong>${esc(name)}</strong>${category?" · "+esc(category):""}</p>
<p style="margin-top:8px">Site criado com <a href="/">ZE SITES PRO</a> · <a href="#inicio">Voltar ao topo</a></p></footer>

${wa?`<a class="wa-float" href="${esc(mainWa)}" target="_blank" rel="noopener" aria-label="Chamar ${esc(name)} no WhatsApp"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M17.5 14.4c-.3-.15-1.76-.87-2.03-.97-.27-.1-.47-.15-.67.15-.2.3-.77.97-.94 1.17-.17.2-.35.22-.65.07-.3-.15-1.26-.46-2.4-1.48-.89-.79-1.48-1.77-1.66-2.07-.17-.3-.02-.46.13-.61.14-.14.3-.35.45-.52.15-.18.2-.3.3-.5.1-.2.05-.38-.03-.53-.07-.15-.67-1.62-.92-2.22-.24-.58-.49-.5-.67-.51h-.57c-.2 0-.52.07-.8.37-.27.3-1.04 1.02-1.04 2.5 0 1.47 1.07 2.9 1.22 3.1.15.2 2.11 3.22 5.1 4.51.71.31 1.27.49 1.7.63.72.23 1.37.2 1.88.12.58-.09 1.76-.72 2.01-1.41.25-.7.25-1.29.17-1.41-.07-.13-.27-.2-.57-.35M12.04 21.79h-.01a9.87 9.87 0 0 1-5.03-1.38l-.36-.21-3.74.98 1-3.65-.24-.37a9.86 9.86 0 0 1-1.51-5.26c0-5.45 4.44-9.88 9.9-9.88a9.82 9.82 0 0 1 6.99 2.9 9.82 9.82 0 0 1 2.9 7c0 5.45-4.45 9.87-9.9 9.87m8.42-18.3A11.8 11.8 0 0 0 12.04 0C5.5 0 .16 5.34.16 11.9c0 2.1.55 4.14 1.59 5.95L.06 24l6.3-1.65a11.9 11.9 0 0 0 5.68 1.45h.01c6.55 0 11.89-5.34 11.89-11.9 0-3.18-1.24-6.16-3.48-8.41"/></svg></a>`:""}

<script>
var nav=document.getElementById("nav");
addEventListener("scroll",function(){nav.classList.toggle("scrolled",scrollY>40);
document.querySelectorAll("[data-parallax]").forEach(function(el){el.style.translate="0 "+(scrollY*parseFloat(el.dataset.parallax))+"px";});},{passive:true});
var io=new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){e.target.classList.add("in");io.unobserve(e.target);}});},{threshold:.12});
document.querySelectorAll(".rv").forEach(function(el){io.observe(el);});
var card=document.getElementById("tilt"),hero=document.querySelector(".hero");
function tilt(x,y){var r=hero.getBoundingClientRect();var px=(x-r.left)/r.width-.5,py=(y-r.top)/r.height-.5;
card.style.setProperty("--ry",(px*16)+"deg");card.style.setProperty("--rx",(-py*13)+"deg");}
hero.addEventListener("pointermove",function(e){tilt(e.clientX,e.clientY);});
hero.addEventListener("pointerleave",function(){card.style.setProperty("--rx","0deg");card.style.setProperty("--ry","0deg");});
</script>
</body></html>`;
}

// ---------- API ----------
async function readJson(req){try{return await req.json();}catch{return {};}}
function cleanProject(b){
  return {
    name:String(b.name||"").trim().slice(0,80),
    slug:slugify(b.slug||b.name||""),
    category:String(b.category||"").trim().slice(0,60),
    description:String(b.description||"").trim().slice(0,1000),
    services:String(b.services||"").trim().slice(0,2000),
    whatsapp:cleanWhats(b.whatsapp),
    color:validColor(b.color),
    model:validModel(b.model),
  };
}

export default {
  async fetch(req,env){
    const url=new URL(req.url),path=url.pathname,db=env.DB;
    if(!db)return json({error:"Banco D1 (binding DB) não configurado."},500);
    await ensureSchema(db);
    try{
      if(path==="/"&&req.method==="GET"){if(env.ASSETS)return env.ASSETS.fetch(req);return html(landing());}
      if(path==="/app"&&req.method==="GET")return html(appPage());
      if(path.startsWith("/s/")&&req.method==="GET"){
        const slug=decodeURIComponent(path.slice(3)).toLowerCase();
        if(!validSlug(slug))return html(page("Não encontrado","<h1>Site não encontrado</h1>"),404);
        const p=await db.prepare("SELECT * FROM projects WHERE slug=? AND published=1").bind(slug).first();
        if(!p)return html(page("Não encontrado","<h1>Site não encontrado</h1><p>Confira o endereço ou crie o seu em <a href=\"/app\">ZE SITES PRO</a>.</p>"),404);
        return html(renderSite(p,url.origin+path));
      }
      if(path==="/api/register"&&req.method==="POST"){
        const b=await readJson(req),email=String(b.email||"").trim().toLowerCase(),password=String(b.password||"");
        if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))return json({error:"E-mail inválido."},400);
        if(password.length<8)return json({error:"Senha com pelo menos 8 caracteres."},400);
        const exists=await db.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
        if(exists)return json({error:"E-mail já cadastrado. Faça login."},409);
        const salt=randHex(16),hash=await pbkdf2(password,salt);
        const r=await db.prepare("INSERT INTO users(email,pass_hash,salt,created_at) VALUES(?,?,?,?)").bind(email,hash,salt,Date.now()).run();
        return json({ok:true},201,{"Set-Cookie":await makeSession(db,r.meta.last_row_id)});
      }
      if(path==="/api/login"&&req.method==="POST"){
        const b=await readJson(req),email=String(b.email||"").trim().toLowerCase(),password=String(b.password||"");
        const ip=req.headers.get("CF-Connecting-IP")||"local",since=Date.now()-LOGIN_WINDOW_MS;
        const att=await db.prepare("SELECT COUNT(*) AS c FROM login_attempts WHERE email=? AND ts>?").bind(email,since).first();
        if(att&&att.c>=LOGIN_MAX)return json({error:"Muitas tentativas. Aguarde 15 minutos."},429);
        const u=await db.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
        const ok=u&&timingSafeEq(await pbkdf2(password,u.salt),u.pass_hash);
        if(!ok){
          await db.prepare("INSERT INTO login_attempts(email,ip,ts) VALUES(?,?,?)").bind(email,ip,Date.now()).run();
          return json({error:"E-mail ou senha incorretos."},401);
        }
        await db.prepare("DELETE FROM login_attempts WHERE email=?").bind(email).run();
        return json({ok:true},200,{"Set-Cookie":await makeSession(db,u.id)});
      }
      if(path==="/api/logout"&&req.method==="POST"){
        const t=cookieToken(req);
        if(t)await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(t)).run();
        return json({ok:true},200,{"Set-Cookie":"sess=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"});
      }
      if(path.startsWith("/api/")){
        const user=await currentUser(req,db);
        if(!user)return json({error:"Faça login."},401);
        if(path==="/api/me"&&req.method==="GET")return json({id:user.id,email:user.email});
        if(path==="/api/projects"&&req.method==="GET"){
          const {results}=await db.prepare("SELECT * FROM projects WHERE user_id=? ORDER BY id").bind(user.id).all();
          return json({projects:results});
        }
        if(path==="/api/projects"&&req.method==="POST"){
          const p=cleanProject(await readJson(req));
          if(!p.name)return json({error:"Informe o nome do negócio."},400);
          if(!validSlug(p.slug))return json({error:"Endereço inválido ou reservado. Use letras minúsculas, números e hífen (3 a 40 caracteres)."},400);
          const count=await db.prepare("SELECT COUNT(*) AS c FROM projects WHERE user_id=?").bind(user.id).first();
          if(count.c>=MAX_SITES)return json({error:`Limite de ${MAX_SITES} sites por conta atingido.`},403);
          const taken=await db.prepare("SELECT id FROM projects WHERE slug=?").bind(p.slug).first();
          if(taken)return json({error:"Esse endereço já está em uso. Escolha outro."},409);
          const now=Date.now();
          const r=await db.prepare("INSERT INTO projects(user_id,slug,name,category,description,services,whatsapp,color,model,published,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?)")
            .bind(user.id,p.slug,p.name,p.category,p.description,p.services,p.whatsapp,p.color,p.model,now,now).run();
          return json({ok:true,id:r.meta.last_row_id,slug:p.slug,url:"/s/"+p.slug},201);
        }
        const m=path.match(/^\/api\/projects\/(\d+)$/);
        if(m&&(req.method==="PUT"||req.method==="DELETE")){
          const id=Number(m[1]);
          const own=await db.prepare("SELECT * FROM projects WHERE id=? AND user_id=?").bind(id,user.id).first();
          if(!own)return json({error:"Site não encontrado na sua conta."},404);
          if(req.method==="DELETE"){
            await db.prepare("DELETE FROM projects WHERE id=? AND user_id=?").bind(id,user.id).run();
            return json({ok:true});
          }
          const p=cleanProject(await readJson(req));
          if(!p.name)return json({error:"Informe o nome do negócio."},400);
          if(!validSlug(p.slug))return json({error:"Endereço inválido ou reservado."},400);
          const taken=await db.prepare("SELECT id FROM projects WHERE slug=? AND id<>?").bind(p.slug,id).first();
          if(taken)return json({error:"Esse endereço já está em uso. Escolha outro."},409);
          await db.prepare("UPDATE projects SET slug=?,name=?,category=?,description=?,services=?,whatsapp=?,color=?,model=?,updated_at=? WHERE id=? AND user_id=?")
            .bind(p.slug,p.name,p.category,p.description,p.services,p.whatsapp,p.color,p.model,Date.now(),id,user.id).run();
          return json({ok:true,id,slug:p.slug,url:"/s/"+p.slug});
        }
        return json({error:"Rota não encontrada."},404);
      }
      return html(page("Não encontrado","<h1>Página não encontrada</h1><p><a href=\"/\">Voltar</a></p>"),404);
    }catch(e){
      return json({error:"Erro interno. Tente novamente."},500);
    }
  }
};
