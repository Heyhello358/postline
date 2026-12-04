const enc = new TextEncoder();
const uid = () => crypto.randomUUID();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
async function hashPassword(password) {
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256);
  return "pbkdf2$100000$"+b64(salt)+"$"+b64(bits);
}
export async function onRequest({request,env}) {
  try {
    if(!env.DB) return Response.json({error:"Database binding DB is missing."},{status:503});
    const data=await request.json().catch(()=>({}));
    const email=String(data.email||"").trim().toLowerCase();
    const name=String(data.name||"").trim().slice(0,80);
    const password=String(data.password||"");
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254) return Response.json({error:"Enter a valid email address."},{status:400});
    if(password.length<8||password.length>128) return Response.json({error:"Password must be 8–128 characters."},{status:400});
    if(!/(?=(?:.*[A-Z]){2,})(?=(?:.*[0-9]){3,})(?=.*[^A-Za-z0-9])/.test(password)) return Response.json({error:"Use at least 2 capital letters, 3 numbers and 1 symbol."},{status:400});
    if(await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first()) return Response.json({error:"An account with that email already exists."},{status:409});
    const userId=uid(),orgId=uid(),sid=uid(),passwordHash=await hashPassword(password);
    await env.DB.prepare("INSERT INTO users (id,email,name,password_hash) VALUES (?,?,?,?)").bind(userId,email,name||null,passwordHash).run();
    await env.DB.prepare("INSERT INTO organizations (id,name) VALUES (?,?)").bind(orgId,(name||email.split("@")[0])+"'s workspace").run();
    await env.DB.prepare("INSERT INTO memberships (id,user_id,organization_id,role) VALUES (?,?,?,'OWNER')").bind(uid(),userId,orgId).run();
    await env.DB.prepare("INSERT INTO sessions (id,user_id,expires_at) VALUES (?,?,?)").bind(sid,userId,Math.floor(Date.now()/1000)+2592000).run();
    return Response.json({user:{id:userId,email,name,role:"OWNER"}},{status:201,headers:{"set-cookie":"postline_session="+encodeURIComponent(sid)+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000","cache-control":"no-store"}});
  } catch(error) {
    return Response.json({error:"Registration failed",detail:error instanceof Error?error.stack||error.message:"Unknown runtime error"},{status:500});
  }
}
