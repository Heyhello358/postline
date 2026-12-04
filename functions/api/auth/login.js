const enc=new TextEncoder();
const uid=()=>crypto.randomUUID();
function decode(s){return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));}
async function verifyPassword(password,stored){
 const [kind,rounds,saltText,hashText]=(stored||"").split("$");
 if(kind!=="pbkdf2"||!rounds||!saltText||!hashText)return false;
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:decode(saltText),iterations:Number(rounds),hash:"SHA-256"},key,256);
 const a=new Uint8Array(bits),b=decode(hashText);
 return a.length===b.length&&a.every((v,i)=>v===b[i]);
}
export async function onRequest({request,env}){
 try{
  if(!env.DB)return Response.json({error:"Database binding DB is missing."},{status:503});
  const data=await request.json().catch(()=>({}));
  const email=String(data.email||"").trim().toLowerCase(),password=String(data.password||"");
  const user=await env.DB.prepare("SELECT id,email,name,password_hash FROM users WHERE email=?").bind(email).first();
  if(!user||!(await verifyPassword(password,user.password_hash)))return Response.json({error:"Email or password is incorrect."},{status:401});
  const membership=await env.DB.prepare("SELECT organization_id,role FROM memberships WHERE user_id=? LIMIT 1").bind(user.id).first();
  if(!membership)return Response.json({error:"This account has no workspace."},{status:403});
  const security=await env.DB.prepare("SELECT totp_enabled FROM user_security WHERE user_id=?").bind(user.id).first();
  if(security?.totp_enabled){
   const challengeId=uid();
   await env.DB.prepare("INSERT INTO login_challenges (id,user_id,expires_at) VALUES (?,?,?)").bind(challengeId,user.id,Math.floor(Date.now()/1000)+300).run();
   return Response.json({requiresTwoFactor:true,challengeId},{headers:{"cache-control":"no-store"}});
  }
  const sid=uid();
  await env.DB.prepare("INSERT INTO sessions (id,user_id,expires_at) VALUES (?,?,?)").bind(sid,user.id,Math.floor(Date.now()/1000)+2592000).run();
  return Response.json({user:{id:user.id,email:user.email,name:user.name,role:membership.role}},{headers:{"set-cookie":"postline_session="+encodeURIComponent(sid)+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000","cache-control":"no-store"}});
 }catch(error){return Response.json({error:"Login failed",detail:error instanceof Error?error.message:"Unknown runtime error"},{status:500});}
}
