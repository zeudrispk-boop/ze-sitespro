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
const SEC={"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: https:"};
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

export function renderSite(p){
  const color=validColor(p.color),model=validModel(p.model);
  const services=String(p.services||"").split("\n").map(s=>s.trim()).filter(Boolean).slice(0,30);
  const wa=cleanWhats(p.whatsapp);
  const cta=wa?`<p><a class="btn" href="https://wa.me/${wa}?text=${encodeURIComponent("Olá! Vi o site de "+p.name+" e quero mais informações.")}" target="_blank" rel="noopener">Pedir no WhatsApp</a></p>`:"";
  const titles={moderno:"Bem-vindo",restaurante:"Nosso cardápio",loja:"Nossos produtos",servicos:"Nossos serviços"};
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(p.name)}${p.category?" — "+esc(p.category):""}</title>
<meta name="description" content="${esc(String(p.description||"").slice(0,160))}">
<style>body{font-family:system-ui,sans-serif;margin:0;color:#111827}header{background:${color};color:#fff;padding:56px 20px;text-align:center}main{max-width:760px;margin:0 auto;padding:28px 20px}.btn{display:inline-block;background:${color};color:#fff;padding:13px 26px;border-radius:10px;text-decoration:none;font-weight:700}li{margin:8px 0}footer{text-align:center;color:#6b7280;padding:24px;font-size:14px}</style></head>
<body><header><h1>${esc(p.name)}</h1>${p.category?`<p>${esc(p.category)}</p>`:""}${cta}</header>
<main>${p.description?`<section><h2>Sobre</h2><p>${esc(p.description)}</p></section>`:""}
${services.length?`<section><h2>${titles[model]}</h2><ul>${services.map(s=>`<li>${esc(s)}</li>`).join("")}</ul></section>`:""}
<section><h2>Contato</h2>${cta||"<p>Fale conosco pelo WhatsApp.</p>"}</section></main>
<footer>Site criado com ZE SITES PRO</footer></body></html>`;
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
        return html(renderSite(p));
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
