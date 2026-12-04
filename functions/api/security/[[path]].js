import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";

const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64 = (value) => Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));
const RP_ID = "mail.craby.site";
const ORIGIN = "https://mail.craby.site";
const ISSUER = "Postline";

function json(data,status=200,headers={}) {
  return Response.json(data,{status,headers:{"cache-control":"no-store",...headers}});
}
function cookie(request,name) {
  const raw=request.headers.get("Cookie")||"";
  const item=raw.split(";").map(v=>v.trim()).find(v=>v.startsWith(name+"="));
  return item?decodeURIComponent(item.slice(name.length+1)):null;
}
const sessionCookie=(sid,maxAge)=>"postline_session="+encodeURIComponent(sid)+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+maxAge;
async function body(request){return await request.json().catch(()=>({}));}
async function currentUser(request,env) {
  const sid=cookie(request,"postline_session");
  if(!sid)return null;
  return await env.DB.prepare("SELECT u.id,u.email,u.name,m.role FROM sessions s JOIN users u ON u.id=s.user_id JOIN memberships m ON m.user_id=u.id WHERE s.id=? AND s.expires_at>? LIMIT 1").bind(sid,Math.floor(Date.now()/1000)).first();
}
function base32Encode(bytes) {
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits=0,value=0,out="";
  for(const byte of bytes){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5;}}
  if(bits)out+=alphabet[(value<<(5-bits))&31];
  return out;
}
function base32Decode(text) {
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits=0,value=0,out=[];
  for(const ch of text.toUpperCase().replace(/=+$/,"")){const n=alphabet.indexOf(ch);if(n<0)throw new Error("Invalid authenticator secret.");value=(value<<5)|n;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;}}
  return new Uint8Array(out);
}
async function encryptSecret(secret,env) {
  if(!env.POSTLINE_ENCRYPTION_KEY)throw new Error("POSTLINE_ENCRYPTION_KEY is not configured.");
  const key=await crypto.subtle.importKey("raw",unb64(env.POSTLINE_ENCRYPTION_KEY),{name:"AES-GCM"},false,["encrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,enc.encode(secret));
  return b64(iv)+"."+b64(encrypted);
}
async function decryptSecret(value,env) {
  if(!env.POSTLINE_ENCRYPTION_KEY)throw new Error("POSTLINE_ENCRYPTION_KEY is not configured.");
  const [ivText,dataText]=String(value||"").split(".");
  if(!ivText||!dataText)throw new Error("Stored authenticator secret is invalid.");
  const key=await crypto.subtle.importKey("raw",unb64(env.POSTLINE_ENCRYPTION_KEY),{name:"AES-GCM"},false,["decrypt"]);
  const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(ivText)},key,unb64(dataText));
  return new TextDecoder().decode(plain);
}
async function verifyTotp(secret,code,lastCounter=-1) {
  if(!/^\d{6}$/.test(String(code||"")))return null;
  const key=await crypto.subtle.importKey("raw",base32Decode(secret),{name:"HMAC",hash:"SHA-1"},false,["sign"]);
  const current=Math.floor(Date.now()/30000);
  for(const counter of [current-1,current,current+1]){
    if(counter<=lastCounter)continue;
    const msg=new Uint8Array(8);
    let n=BigInt(counter);
    for(let i=7;i>=0;i--){msg[i]=Number(n&255n);n>>=8n;}
    const mac=new Uint8Array(await crypto.subtle.sign("HMAC",key,msg));
    const offset=mac[mac.length-1]&15;
    const binary=((mac[offset]&127)<<24)|(mac[offset+1]<<16)|(mac[offset+2]<<8)|mac[offset+3];
    const expected=String(binary%1000000).padStart(6,"0");
    let diff=0;for(let i=0;i<6;i++)diff|=expected.charCodeAt(i)-String(code)[i].charCodeAt(0);
    if(diff===0)return counter;
  }
  return null;
}
async function recoveryHash(code) {
  const digest=await crypto.subtle.digest("SHA-256",enc.encode(String(code).replace(/-/g,"").toUpperCase()));
  return [...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join("");
}
function makeRecoveryCodes() {
  const alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return Array.from({length:10},()=>{
    const bytes=crypto.getRandomValues(new Uint8Array(12));
    const raw=Array.from(bytes,b=>alphabet[b%alphabet.length]).join("");
    return raw.match(/.{1,4}/g).join("-");
  });
}
async function issueSession(env,userId) {
  const membership=await env.DB.prepare("SELECT role FROM memberships WHERE user_id=? LIMIT 1").bind(userId).first();
  if(!membership)return null;
  const sid=uid();
  await env.DB.prepare("INSERT INTO sessions (id,user_id,expires_at) VALUES (?,?,?)").bind(sid,userId,Math.floor(Date.now()/1000)+2592000).run();
  const user=await env.DB.prepare("SELECT id,email,name FROM users WHERE id=?").bind(userId).first();
  return {user:{...user,role:membership.role},cookie:sessionCookie(sid,2592000)};
}
async function saveChallenge(env,userId,purpose,challenge) {
  const id=uid();
  await env.DB.prepare("INSERT INTO auth_challenges (id,user_id,challenge,purpose,expires_at) VALUES (?,?,?,?,?)").bind(id,userId,challenge,purpose,Math.floor(Date.now()/1000)+300).run();
  return id;
}
export async function onRequest({request,env,params}) {
  try {
    if(!env.DB)return json({error:"Database binding DB is missing."},503);
    const parts=Array.isArray(params?.path)?params.path:String(params?.path||"").split("/").filter(Boolean);
    const method=request.method.toUpperCase();
    const path=parts.join("/");
    const data=method==="POST"?await body(request):{};
    if(method==="POST"&&request.headers.get("Origin")&&request.headers.get("Origin")!==new URL(request.url).origin)return json({error:"Cross-origin request rejected."},403);

    // Password login second factor
    if(path==="totp/login"&&method==="POST") {
      const challenge=await env.DB.prepare("SELECT c.id,c.user_id,c.expires_at,c.attempts,s.totp_secret_encrypted,s.last_totp_counter FROM login_challenges c JOIN user_security s ON s.user_id=c.user_id WHERE c.id=? AND s.totp_enabled=1").bind(String(data.challengeId||"")).first();
      if(!challenge||challenge.expires_at<=Math.floor(Date.now()/1000)||challenge.attempts>=5)return json({error:"This sign-in challenge expired or is locked. Sign in again."},401);
      await env.DB.prepare("UPDATE login_challenges SET attempts=attempts+1 WHERE id=?").bind(challenge.id).run();
      const secret=await decryptSecret(challenge.totp_secret_encrypted,env);
      const counter=await verifyTotp(secret,data.code,challenge.last_totp_counter);
      if(counter!==null) {
        const update=await env.DB.prepare("UPDATE user_security SET last_totp_counter=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND last_totp_counter<?").bind(counter,challenge.user_id,counter).run();
        if(!update.meta.changes)return json({error:"That authenticator code has already been used."},401);
      } else {
        const recoveryCode=String(data.code||"").replace(/[^A-Za-z0-9]/g,"").toUpperCase();
        const digest=await recoveryHash(recoveryCode);
        const recovery=await env.DB.prepare("SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL").bind(challenge.user_id,digest).first();
        if(!recovery)return json({error:"That authenticator or recovery code is incorrect."},401);
        await env.DB.prepare("DELETE FROM recovery_codes WHERE id=? AND user_id=?").bind(recovery.id,challenge.user_id).run();
      }
      await env.DB.prepare("DELETE FROM login_challenges WHERE id=?").bind(challenge.id).run();
      const session=await issueSession(env,challenge.user_id);
      if(!session)return json({error:"This account has no workspace."},403);
      return json({user:session.user},200,{"set-cookie":session.cookie});
    }

    // Password-protected account settings
    const user=await currentUser(request,env);
    if(path==="totp/status"&&method==="GET") {
      if(!user)return json({error:"Sign in to continue."},401);
      const sec=await env.DB.prepare("SELECT totp_enabled FROM user_security WHERE user_id=?").bind(user.id).first();
      const {results}=await env.DB.prepare("SELECT id,created_at,last_used_at,device_type,backed_up FROM webauthn_credentials WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all();
      const recovery=await env.DB.prepare("SELECT COUNT(*) AS count FROM recovery_codes WHERE user_id=? AND used_at IS NULL").bind(user.id).first();
      return json({totpEnabled:!!sec?.totp_enabled,passkeys:results,recoveryCodesRemaining:recovery?.count||0});
    }
    if(path==="totp/setup"&&method==="POST") {
      if(!user)return json({error:"Sign in to continue."},401);
      const secret=base32Encode(crypto.getRandomValues(new Uint8Array(20)));
      const encrypted=await encryptSecret(secret,env);
      await env.DB.prepare("INSERT INTO user_security (user_id,totp_secret_encrypted,totp_enabled,last_totp_counter) VALUES (?,?,0,0) ON CONFLICT(user_id) DO UPDATE SET totp_secret_encrypted=excluded.totp_secret_encrypted,totp_enabled=0,last_totp_counter=0,updated_at=CURRENT_TIMESTAMP").bind(user.id,encrypted).run();
      const uri="otpauth://totp/"+encodeURIComponent(ISSUER+":"+user.email)+"?secret="+secret+"&issuer="+encodeURIComponent(ISSUER)+"&algorithm=SHA1&digits=6&period=30";
      return json({secret,otpauthUri:uri});
    }
    if(path==="totp/enable"&&method==="POST") {
      if(!user)return json({error:"Sign in to continue."},401);
      const sec=await env.DB.prepare("SELECT totp_secret_encrypted FROM user_security WHERE user_id=?").bind(user.id).first();
      if(!sec?.totp_secret_encrypted)return json({error:"Start authenticator setup first."},400);
      const secret=await decryptSecret(sec.totp_secret_encrypted,env);
      const counter=await verifyTotp(secret,data.code,-1);
      if(counter===null)return json({error:"The code is incorrect. Check your authenticator's time and try again."},400);
      await env.DB.prepare("UPDATE user_security SET totp_enabled=1,last_totp_counter=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(counter,user.id).run();
      await env.DB.prepare("DELETE FROM recovery_codes WHERE user_id=?").bind(user.id).run();
      const recoveryCodes=makeRecoveryCodes();
      for(const code of recoveryCodes)await env.DB.prepare("INSERT INTO recovery_codes (id,user_id,code_hash) VALUES (?,?,?)").bind(uid(),user.id,await recoveryHash(code)).run();
      return json({ok:true,totpEnabled:true,recoveryCodes});
    }
    if(path==="totp/disable"&&method==="POST") {
      if(!user)return json({error:"Sign in to continue."},401);
      const sec=await env.DB.prepare("SELECT totp_secret_encrypted,last_totp_counter FROM user_security WHERE user_id=? AND totp_enabled=1").bind(user.id).first();
      if(!sec)return json({error:"Two-factor authentication is not enabled."},400);
      const secret=await decryptSecret(sec.totp_secret_encrypted,env);
      const counter=await verifyTotp(secret,data.code,sec.last_totp_counter);
      if(counter===null)return json({error:"The authenticator code is incorrect."},400);
      await env.DB.prepare("UPDATE user_security SET totp_enabled=0,totp_secret_encrypted=NULL,last_totp_counter=0,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id).run();
      await env.DB.prepare("DELETE FROM recovery_codes WHERE user_id=?").bind(user.id).run();
      return json({ok:true,totpEnabled:false});
    }

    // Passkey management
    if(path==="passkeys"&&method==="GET") {
      if(!user)return json({error:"Sign in to continue."},401);
      const {results}=await env.DB.prepare("SELECT id,created_at,last_used_at,device_type,backed_up FROM webauthn_credentials WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all();
      return json({passkeys:results});
    }
    if(path==="passkeys/register/options"&&method==="POST") {
      if(!user)return json({error:"Sign in to continue."},401);
      const {results}=await env.DB.prepare("SELECT credential_id,transports FROM webauthn_credentials WHERE user_id=?").bind(user.id).all();
      const options=await generateRegistrationOptions({
        rpName:"Postline",rpID:RP_ID,userID:enc.encode(user.id),userName:user.email,userDisplayName:user.name||user.email,
        attestationType:"none",timeout:60000,
        authenticatorSelection:{residentKey:"preferred",userVerification:"required"},
        supportedAlgorithmIDs:[-7,-257],
        excludeCredentials:results.map(c=>({id:c.credential_id,transports:JSON.parse(c.transports||"[]")})),
      });
      const challengeId=await saveChallenge(env,user.id,"passkey-register",options.challenge);
      return json({options,challengeId});
    }
    if(path==="passkeys/register/verify"&&method==="POST") {
      if(!user)return json({error:"Sign in to continue."},401);
      const saved=await env.DB.prepare("SELECT challenge FROM auth_challenges WHERE id=? AND user_id=? AND purpose='passkey-register' AND expires_at>?").bind(String(data.challengeId||""),user.id,Math.floor(Date.now()/1000)).first();
      if(!saved)return json({error:"Passkey registration expired. Start again."},400);
      const verification=await verifyRegistrationResponse({response:data.response,expectedChallenge:saved.challenge,expectedOrigin:ORIGIN,expectedRPID:RP_ID,requireUserVerification:true,supportedAlgorithmIDs:[-7,-257]});
      if(!verification.verified||!verification.registrationInfo)return json({error:"Passkey verification failed."},400);
      const cred=verification.registrationInfo.credential;
      await env.DB.prepare("INSERT INTO webauthn_credentials (id,user_id,credential_id,public_key,counter,transports,device_type,backed_up) VALUES (?,?,?,?,?,?,?,?)").bind(uid(),user.id,cred.id,b64(cred.publicKey),cred.counter,JSON.stringify(cred.transports||data.response?.response?.transports||[]),verification.registrationInfo.credentialDeviceType,verification.registrationInfo.credentialBackedUp?1:0).run();
      await env.DB.prepare("DELETE FROM auth_challenges WHERE id=?").bind(String(data.challengeId)).run();
      return json({verified:true});
    }
    if(path.startsWith("passkeys/")&&method==="DELETE") {
      if(!user)return json({error:"Sign in to continue."},401);
      const id=parts[1];
      const result=await env.DB.prepare("DELETE FROM webauthn_credentials WHERE id=? AND user_id=?").bind(id,user.id).run();
      return result.meta.changes?json({ok:true}):json({error:"Passkey not found."},404);
    }

    // Passwordless passkey sign-in
    if(path==="passkeys/login/options"&&method==="POST") {
      const email=String(data.email||"").trim().toLowerCase();
      const account=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
      if(!account)return json({error:"No passkeys are registered for that account."},404);
      const {results}=await env.DB.prepare("SELECT credential_id,transports FROM webauthn_credentials WHERE user_id=?").bind(account.id).all();
      if(!results.length)return json({error:"No passkeys are registered for that account."},404);
      const options=await generateAuthenticationOptions({rpID:RP_ID,timeout:60000,userVerification:"required",allowCredentials:results.map(c=>({id:c.credential_id,transports:JSON.parse(c.transports||"[]")}))});
      const challengeId=await saveChallenge(env,account.id,"passkey-login",options.challenge);
      return json({options,challengeId});
    }
    if(path==="passkeys/login/verify"&&method==="POST") {
      const saved=await env.DB.prepare("SELECT user_id,challenge FROM auth_challenges WHERE id=? AND purpose='passkey-login' AND expires_at>?").bind(String(data.challengeId||""),Math.floor(Date.now()/1000)).first();
      if(!saved)return json({error:"Passkey sign-in expired. Try again."},400);
      const credential=await env.DB.prepare("SELECT * FROM webauthn_credentials WHERE user_id=? AND credential_id=?").bind(saved.user_id,String(data.response?.id||"")).first();
      if(!credential)return json({error:"This passkey is not registered to the account."},401);
      const verification=await verifyAuthenticationResponse({
        response:data.response,expectedChallenge:saved.challenge,expectedOrigin:ORIGIN,expectedRPID:RP_ID,requireUserVerification:true,
        credential:{id:credential.credential_id,publicKey:unb64(credential.public_key),counter:credential.counter,transports:JSON.parse(credential.transports||"[]")},
      });
      if(!verification.verified)return json({error:"Passkey verification failed."},401);
      await env.DB.prepare("UPDATE webauthn_credentials SET counter=?,last_used_at=CURRENT_TIMESTAMP,device_type=?,backed_up=? WHERE id=?").bind(verification.authenticationInfo.newCounter,verification.authenticationInfo.credentialDeviceType,verification.authenticationInfo.credentialBackedUp?1:0,credential.id).run();
      await env.DB.prepare("DELETE FROM auth_challenges WHERE id=?").bind(String(data.challengeId)).run();
      const session=await issueSession(env,saved.user_id);
      if(!session)return json({error:"This account has no workspace."},403);
      return json({user:session.user},200,{"set-cookie":session.cookie});
    }
    return json({error:"Not found."},404);
  } catch(error) {
    console.error("Postline security API error:",error);
    return json({error:"Security request failed.",detail:error instanceof Error?error.message:"Unknown error"},500);
  }
}
