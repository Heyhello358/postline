const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
});
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const hex = (bytes) => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2,"0")).join("");
async function passwordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name:"PBKDF2", salt, iterations:100000, hash:"SHA-256" }, key, 256);
  return "pbkdf2$100000$" + b64(salt) + "$" + b64(bits);
}
async function passwordVerify(password, stored) {
  const [kind, rounds, saltText, hashText] = (stored || "").split("$");
  if (kind !== "pbkdf2" || !rounds || !saltText || !hashText) return false;
  const decode = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/") + "=".repeat((4-s.length%4)%4)), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name:"PBKDF2", salt:decode(saltText), iterations:Number(rounds), hash:"SHA-256" }, key, 256);
  const a = new Uint8Array(bits), b = decode(hashText);
  return a.length === b.length && a.every((v,i) => v === b[i]);
}
function cookieValue(request, name) {
  const raw = request.headers.get("Cookie") || "";
  const item = raw.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}
async function currentUser(request, env) {
  const sid = cookieValue(request, "postline_session");
  if (!sid) return null;
  const row = await env.DB.prepare("SELECT u.id,u.email,u.name,m.organization_id,m.role FROM sessions s JOIN users u ON u.id=s.user_id JOIN memberships m ON m.user_id=u.id WHERE s.id=? AND s.expires_at>? LIMIT 1").bind(sid, Math.floor(Date.now()/1000)).first();
  return row || null;
}
const sessionCookie = (sid, maxAge) => `postline_session=${encodeURIComponent(sid)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
async function body(request) { try { return await request.json(); } catch { return {}; } }
function cleanDomain(value) {
  const domain = String(value || "").trim().toLowerCase().replace(/\.$/,"");
  if (domain.length > 253 || !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)) return null;
  return domain;
}
async function handleRequest({ request, env }) {
  if (!env.DB) return json({ error:"Database binding DB is missing." }, 503);
  const url = new URL(request.url);
  const parts = url.pathname.replace(/^\/api\/?/,"").split("/").filter(Boolean);
  const method = request.method.toUpperCase();

  if (parts[0] === "health" && method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
    return json({ ok:true, database:"connected", accounts:row.count });
  }

  if (parts[0] === "auth" && parts[1] === "register" && method === "POST") {
    const data = await body(request);
    const email = String(data.email || "").trim().toLowerCase();
    const name = String(data.name || "").trim().slice(0,80);
    const password = String(data.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({error:"Enter a valid email address."},400);
    if (password.length < 12 || password.length > 128) return json({error:"Password must be 12–128 characters."},400);
    const exists = await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
    if (exists) return json({error:"An account with that email already exists."},409);
    const userId=uid(), orgId=uid(), sid=uid();
    const hash=await passwordHash(password);
    await env.DB.prepare("INSERT INTO users (id,email,name,password_hash) VALUES (?,?,?,?)").bind(userId,email,name || null,hash).run();
    await env.DB.prepare("INSERT INTO organizations (id,name) VALUES (?,?)").bind(orgId,(name || email.split("@")[0]) + "'s workspace").run();
    await env.DB.prepare("INSERT INTO memberships (id,user_id,organization_id,role) VALUES (?,?,?,'OWNER')").bind(uid(),userId,orgId).run();
    await env.DB.prepare("INSERT INTO sessions (id,user_id,expires_at) VALUES (?,?,?)").bind(sid,userId,Math.floor(Date.now()/1000)+2592000).run();
    return json({user:{id:userId,email,name,role:"OWNER"}},201,{ "set-cookie":sessionCookie(sid,2592000) });
  }

  if (parts[0] === "auth" && parts[1] === "login" && method === "POST") {
    const data=await body(request), email=String(data.email||"").trim().toLowerCase(), password=String(data.password||"");
    const user=await env.DB.prepare("SELECT id,email,name,password_hash FROM users WHERE email=?").bind(email).first();
    if (!user || !(await passwordVerify(password,user.password_hash))) return json({error:"Email or password is incorrect."},401);
    const membership=await env.DB.prepare("SELECT organization_id,role FROM memberships WHERE user_id=? LIMIT 1").bind(user.id).first();
    if (!membership) return json({error:"This account has no workspace."},403);
    const sid=uid();
    await env.DB.prepare("INSERT INTO sessions (id,user_id,expires_at) VALUES (?,?,?)").bind(sid,user.id,Math.floor(Date.now()/1000)+2592000).run();
    return json({user:{id:user.id,email:user.email,name:user.name,role:membership.role}},200,{"set-cookie":sessionCookie(sid,2592000)});
  }

  if (parts[0] === "auth" && parts[1] === "logout" && method === "POST") {
    const sid=cookieValue(request,"postline_session");
    if (sid) await env.DB.prepare("DELETE FROM sessions WHERE id=?").bind(sid).run();
    return json({ok:true},200,{"set-cookie":sessionCookie("",0)});
  }

  if (parts[0] === "me" && method === "GET") {
    const user=await currentUser(request,env);
    if (!user) return json({user:null},200);
    return json({user:{id:user.id,email:user.email,name:user.name,role:user.role}});
  }

  const user=await currentUser(request,env);
  if (!user) return json({error:"Sign in to continue."},401);
  const orgId=user.organization_id;


  if (parts[0] === "team" && method === "GET") {
    const {results}=await env.DB.prepare("SELECT m.id AS membership_id,u.id,u.email,u.name,m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.organization_id=? ORDER BY CASE m.role WHEN 'OWNER' THEN 0 WHEN 'ADMIN' THEN 1 ELSE 2 END,u.email").bind(orgId).all();
    return json({members:results});
  }
  if (parts[0] === "team" && method === "POST") {
    if (!["OWNER","ADMIN"].includes(user.role)) return json({error:"Only workspace owners and admins can add team members."},403);
    const data=await body(request);
    const email=String(data.email||"").trim().toLowerCase();
    const name=String(data.name||"").trim().slice(0,80);
    const role=String(data.role||"MEMBER").toUpperCase();
    const password=String(data.password||"");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254) return json({error:"Enter a valid email address."},400);
    if (!["ADMIN","MEMBER"].includes(role)) return json({error:"Choose ADMIN or MEMBER."},400);
    if (password.length<8 || password.length>128) return json({error:"Password must be 8–128 characters."},400);
    if (!/(?=(?:.*[A-Z]){2,})(?=(?:.*[0-9]){3,})(?=.*[^A-Za-z0-9])/.test(password)) return json({error:"Use at least 2 capital letters, 3 numbers and 1 symbol."},400);
    if (role==="ADMIN" && user.role!=="OWNER") return json({error:"Only the workspace owner can add admins."},403);
    const existing=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
    if (existing) return json({error:"That email already has a Postline account. Team invitations for existing accounts are not supported yet."},409);
    const userId=uid();
    const hash=await passwordHash(password);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO users (id,email,name,password_hash) VALUES (?,?,?,?)").bind(userId,email,name||null,hash),
      env.DB.prepare("INSERT INTO memberships (id,user_id,organization_id,role) VALUES (?,?,?,?)").bind(uid(),userId,orgId,role)
    ]);
    return json({member:{id:userId,email,name,role},temporaryPassword:password},201);
  }
  if (parts[0] === "team" && parts[1] && method === "DELETE") {
    if (!["OWNER","ADMIN"].includes(user.role)) return json({error:"Only workspace owners and admins can remove team members."},403);
    const target=await env.DB.prepare("SELECT user_id,role FROM memberships WHERE id=? AND organization_id=?").bind(parts[1],orgId).first();
    if (!target) return json({error:"Team member not found."},404);
    if (target.user_id===user.id || target.role==="OWNER") return json({error:"You cannot remove yourself or the workspace owner."},400);
    if (user.role==="ADMIN" && target.role==="ADMIN") return json({error:"Admins cannot remove other admins."},403);
    await env.DB.prepare("DELETE FROM memberships WHERE id=? AND organization_id=?").bind(parts[1],orgId).run();
    return json({ok:true});
  }

  if (parts[0] === "domains" && method === "GET") {
    const {results}=await env.DB.prepare("SELECT id,name,status,verification_token,created_at FROM domains WHERE organization_id=? ORDER BY created_at DESC").bind(orgId).all();
    return json({domains:results.map(d=>({...d,dns:{type:"TXT",name:"_postline-verification."+d.name,value:d.verification_token}}))});
  }
  if (parts[0] === "domains" && method === "POST" && parts.length===1) {
    const data=await body(request), name=cleanDomain(data.domain);
    if (!name) return json({error:"Enter a valid domain, such as example.com."},400);
    const existing=await env.DB.prepare("SELECT id FROM domains WHERE name=?").bind(name).first();
    if (existing) return json({error:"That domain is already registered."},409);
    const id=uid(), token="postline-verify="+uid().replace(/-/g,"");
    await env.DB.prepare("INSERT INTO domains (id,organization_id,name,verification_token) VALUES (?,?,?,?)").bind(id,orgId,name,token).run();
    return json({domain:{id,name,status:"PENDING",dns:{type:"TXT",name:"_postline-verification."+name,value:token}}},201);
  }
  if (parts[0] === "domains" && parts[1] && parts[2] === "verify" && method === "POST") {
    const domain=await env.DB.prepare("SELECT id,name,verification_token FROM domains WHERE id=? AND organization_id=?").bind(parts[1],orgId).first();
    if (!domain) return json({error:"Domain not found."},404);
    try {
      const dns=await fetch("https://cloudflare-dns.com/dns-query?name="+encodeURIComponent("_postline-verification."+domain.name)+"&type=TXT",{headers:{accept:"application/dns-json"}});
      const result=await dns.json();
      const found=(result.Answer||[]).some(a=>String(a.data||"").replace(/^"|"$/g,"").includes(domain.verification_token));
      if (!found) return json({verified:false,error:"TXT record not found yet. DNS can take a little while to update."},200);
      await env.DB.prepare("UPDATE domains SET status='VERIFIED' WHERE id=?").bind(domain.id).run();
      return json({verified:true});
    } catch { return json({verified:false,error:"Could not check DNS right now."},502); }
  }
  if (parts[0] === "domains" && parts[1] && method === "DELETE") {
    const result=await env.DB.prepare("DELETE FROM domains WHERE id=? AND organization_id=?").bind(parts[1],orgId).run();
    return result.meta.changes ? json({ok:true}) : json({error:"Domain not found."},404);
  }

  if (parts[0] === "mailboxes" && method === "GET") {
    const {results}=await env.DB.prepare("SELECT m.id,m.local_part,m.display_name,m.status,m.quota_bytes,d.name AS domain FROM mailboxes m JOIN domains d ON d.id=m.domain_id WHERE d.organization_id=? ORDER BY m.created_at DESC").bind(orgId).all();
    return json({mailboxes:results});
  }
  if (parts[0] === "mailboxes" && method === "POST") {
    const data=await body(request), domainId=String(data.domainId||""), local=String(data.localPart||"").trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._+-]{0,63}$/.test(local)) return json({error:"Mailbox name can use lowercase letters, numbers, dots, underscores, plus and hyphens."},400);
    const domain=await env.DB.prepare("SELECT id,name,status FROM domains WHERE id=? AND organization_id=?").bind(domainId,orgId).first();
    if (!domain) return json({error:"Choose a domain in this workspace."},400);
    if (domain.status!=="VERIFIED") return json({error:"Verify the domain before creating mailboxes."},400);
    const password=Array.from(crypto.getRandomValues(new Uint8Array(18)),b=>"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#"[b%62]).join("");
    const id=uid(), hash=await passwordHash(password);
    try {
      await env.DB.prepare("INSERT INTO mailboxes (id,domain_id,local_part,display_name,password_hash) VALUES (?,?,?,?,?)").bind(id,domainId,local,String(data.displayName||"").slice(0,80)||null,hash).run();
    } catch { return json({error:"That mailbox already exists."},409); }
    return json({mailbox:{id,address:local+"@"+domain.name,local_part:local,domain:domain.name,status:"ACTIVE"},temporaryPassword:password},201);
  }

  if (parts[0] === "aliases" && method === "GET") {
    const {results}=await env.DB.prepare("SELECT a.id,a.local_part,a.targets,a.enabled,d.name AS domain FROM aliases a JOIN domains d ON d.id=a.domain_id WHERE d.organization_id=? ORDER BY a.created_at DESC").bind(orgId).all();
    return json({aliases:results.map(a=>({...a,targets:JSON.parse(a.targets)}))});
  }
  if (parts[0] === "aliases" && method === "POST") {
    const data=await body(request), domainId=String(data.domainId||""), local=String(data.localPart||"").trim().toLowerCase();
    const targets=Array.isArray(data.targets)?data.targets.map(x=>String(x).trim().toLowerCase()).filter(x=>x.length<255):[];
    if (!/^[a-z0-9][a-z0-9._+-]{0,63}$/.test(local) || !targets.length || targets.length>10 || targets.some(x=>!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x))) return json({error:"Enter a valid alias and between 1 and 10 target email addresses."},400);
    const domain=await env.DB.prepare("SELECT id,name FROM domains WHERE id=? AND organization_id=?").bind(domainId,orgId).first();
    if (!domain) return json({error:"Choose a domain in this workspace."},400);
    try { await env.DB.prepare("INSERT INTO aliases (id,domain_id,local_part,targets) VALUES (?,?,?,?)").bind(uid(),domainId,local,JSON.stringify(targets)).run(); }
    catch { return json({error:"That alias already exists."},409); }
    return json({alias:{address:local+"@"+domain.name,targets}},201);
  }
  if (parts[0] === "aliases" && parts[1] && method === "DELETE") {
    const result=await env.DB.prepare("DELETE FROM aliases WHERE id=? AND domain_id IN (SELECT id FROM domains WHERE organization_id=?)").bind(parts[1],orgId).run();
    return result.meta.changes ? json({ok:true}) : json({error:"Alias not found."},404);
  }
  return json({error:"Not found."},404);
}


export async function onRequest(context) {
  try {
    return await handleRequest(context);
  } catch (error) {
    console.error("Postline API failure:", error);
    const detail = error instanceof Error ? error.message : "Unknown runtime error";
    return json({ error: "Postline API failed", detail }, 500);
  }
}
