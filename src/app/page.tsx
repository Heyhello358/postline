"use client";

import { useEffect, useState } from "react";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import {
  Activity, Inbox, Send, Globe2, Users, ShieldAlert, Settings, Plus,
  Bell, ChevronDown, Mail, Copy, Check, Trash2, RefreshCw, LogOut, Lock,
  ArrowUpRight, LoaderCircle
} from "lucide-react";

type User = { id:string; email:string; name:string|null; role:string };
type Domain = { id:string; name:string; status:string; verification_token:string; created_at:string; dns:{type:string;name:string;value:string} };
type Mailbox = { id:string; local_part:string; display_name:string|null; status:string; quota_bytes:number; domain:string };
type Alias = { id:string; local_part:string; targets:string[]; enabled:number; domain:string };
type TeamMember = { membership_id:string; id:string; email:string; name:string|null; role:string };
type Section = "Overview" | "Mailboxes" | "Aliases & forwarding" | "Domains" | "Team" | "Security" | "Settings";

async function api(path:string, options:RequestInit={}) {
  const response = await fetch("/api/"+path, { ...options, headers:{"content-type":"application/json",...(options.headers||{})}, credentials:"same-origin" });
  const raw = await response.text();
  let data:any;
  try { data = JSON.parse(raw); } catch { data = { error: "Unexpected server response.", detail: raw.slice(0,300) }; }
  if (!response.ok) throw new Error([data.error || "Request failed.", data.detail].filter(Boolean).join(": "));
  return data;
}

export default function Home() {
  const [user,setUser] = useState<User|null>(null);
  const [checking,setChecking] = useState(true);
  const [mode,setMode] = useState<"login"|"register"|"twofactor">("login");
  const [loginChallenge,setLoginChallenge] = useState("");
  const [totpEnabled,setTotpEnabled] = useState(false);
  const [totpSecret,setTotpSecret] = useState("");
  const [totpCode,setTotpCode] = useState("");
  const [securityPasskeys,setSecurityPasskeys] = useState<any[]>([]);
  const [recoveryCodes,setRecoveryCodes] = useState<string[]>([]);
  const [recoveryCodesRemaining,setRecoveryCodesRemaining] = useState(0);
  const [auth,setAuth] = useState({name:"",email:"",password:""});
  const [section,setSection] = useState<Section>("Overview");
  const [domains,setDomains] = useState<Domain[]>([]);
  const [mailboxes,setMailboxes] = useState<Mailbox[]>([]);
  const [aliases,setAliases] = useState<Alias[]>([]);
  const [team,setTeam] = useState<TeamMember[]>([]);
  const [teamEmail,setTeamEmail] = useState("");
  const [teamName,setTeamName] = useState("");
  const [teamRole,setTeamRole] = useState("MEMBER");
  const [teamPassword,setTeamPassword] = useState("");
  const [issuedPassword,setIssuedPassword] = useState("");
  const [domainName,setDomainName] = useState("");
  const [mailLocal,setMailLocal] = useState("");
  const [mailDomain,setMailDomain] = useState("");
  const [aliasLocal,setAliasLocal] = useState("");
  const [aliasDomain,setAliasDomain] = useState("");
  const [aliasTargets,setAliasTargets] = useState("");
  const [temporaryPassword,setTemporaryPassword] = useState("");
  const [notice,setNotice] = useState("");
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(false);
  const [copied,setCopied] = useState("");

  async function loadData() {
    const [d,m,a,t] = await Promise.all([api("domains"),api("mailboxes"),api("aliases"),api("team")]);
    setDomains(d.domains||[]); setMailboxes(m.mailboxes||[]); setAliases(a.aliases||[]); setTeam(t.members||[]);
    if (!mailDomain && d.domains?.length) setMailDomain(d.domains[0].id);
    if (!aliasDomain && d.domains?.length) setAliasDomain(d.domains[0].id);
  }
  async function loadSecurity() {
    const r=await api("security/totp/status");
    setTotpEnabled(!!r.totpEnabled);
    setSecurityPasskeys(r.passkeys||[]);
    setRecoveryCodesRemaining(r.recoveryCodesRemaining||0);
  }
  useEffect(() => {
    api("me").then(async r => { setUser(r.user); if(r.user) { await loadData(); await loadSecurity(); } }).catch(e=>setError(e.message)).finally(()=>setChecking(false));
  }, []);

  async function run(action:()=>Promise<void>) {
    setBusy(true); setError(""); setNotice("");
    try { await action(); } catch(e) { setError(e instanceof Error?e.message:"Something went wrong."); }
    finally { setBusy(false); }
  }
  async function authenticate(e:React.FormEvent) {
    e.preventDefault();
    await run(async()=>{
      if(mode==="twofactor") {
        const data=await api("security/totp/login",{method:"POST",body:JSON.stringify({challengeId:loginChallenge,code:totpCode})});
        setUser(data.user); setLoginChallenge(""); setTotpCode(""); await loadData(); await loadSecurity(); setNotice("Signed in successfully.");
        return;
      }
      const data=await api("auth/"+mode,{method:"POST",body:JSON.stringify(auth)});
      if(data.requiresTwoFactor) { setLoginChallenge(data.challengeId); setMode("twofactor"); setNotice("Enter the six-digit code from your authenticator app."); return; }
      setUser(data.user); await loadData(); await loadSecurity(); setNotice(mode==="register"?"Your Postline workspace is ready.":"Signed in successfully.");
    });
  }
  async function startPasskeyLogin() {
    await run(async()=>{
      if(!auth.email.trim()) throw new Error("Enter your account email first.");
      const start=await api("security/passkeys/login/options",{method:"POST",body:JSON.stringify({email:auth.email})});
      const response=await startAuthentication({optionsJSON:start.options});
      const result=await api("security/passkeys/login/verify",{method:"POST",body:JSON.stringify({challengeId:start.challengeId,response})});
      setUser(result.user); await loadData(); await loadSecurity(); setNotice("Signed in with your passkey.");
    });
  }
  async function beginTotpSetup() {
    await run(async()=>{const r=await api("security/totp/setup",{method:"POST"});setTotpSecret(r.secret);setTotpCode("");setNotice("Add the secret to your authenticator app, then enter its six-digit code.");});
  }
  async function enableTotp(e:React.FormEvent) {
    e.preventDefault();
    await run(async()=>{const r=await api("security/totp/enable",{method:"POST",body:JSON.stringify({code:totpCode})});setRecoveryCodes(r.recoveryCodes||[]);setTotpSecret("");setTotpCode("");await loadSecurity();setNotice("Two-factor authentication is enabled. Save your recovery codes now.");});
  }
  async function disableTotp(e:React.FormEvent) {
    e.preventDefault();
    await run(async()=>{await api("security/totp/disable",{method:"POST",body:JSON.stringify({code:totpCode})});setTotpCode("");await loadSecurity();setNotice("Two-factor authentication is disabled.");});
  }
  async function addPasskey() {
    await run(async()=>{const start=await api("security/passkeys/register/options",{method:"POST"});const response=await startRegistration({optionsJSON:start.options});await api("security/passkeys/register/verify",{method:"POST",body:JSON.stringify({challengeId:start.challengeId,response})});await loadSecurity();setNotice("Passkey added to your account.");});
  }
  async function removePasskey(id:string) {
    if(!confirm("Remove this passkey from your account?"))return;
    await run(async()=>{await api("security/passkeys/"+id,{method:"DELETE"});await loadSecurity();setNotice("Passkey removed.");});
  }
  async function logout() {
    await run(async()=>{await api("auth/logout",{method:"POST"});setUser(null);setDomains([]);setMailboxes([]);setAliases([]);setTeam([]);});
  }
  async function addDomain(e:React.FormEvent) {
    e.preventDefault();
    await run(async()=>{const r=await api("domains",{method:"POST",body:JSON.stringify({domain:domainName})});setDomainName("");await loadData();setNotice("Domain added. Add the TXT record shown below, then verify it.");});
  }
  async function verifyDomain(id:string) {
    await run(async()=>{const r=await api("domains/"+id+"/verify",{method:"POST"});await loadData();setNotice(r.verified?"Domain verified.":"TXT record not detected yet.");if(r.error)setError(r.error);});
  }
  async function removeDomain(id:string) {
    if(!confirm("Delete this domain and all its mailboxes and aliases?")) return;
    await run(async()=>{await api("domains/"+id,{method:"DELETE"});await loadData();});
  }
  async function addMailbox(e:React.FormEvent) {
    e.preventDefault();
    await run(async()=>{const r=await api("mailboxes",{method:"POST",body:JSON.stringify({localPart:mailLocal,domainId:mailDomain})});setTemporaryPassword(r.temporaryPassword);setMailLocal("");await loadData();setNotice("Mailbox created. Save its temporary password now.");});
  }
  async function addAlias(e:React.FormEvent) {
    e.preventDefault();
    await run(async()=>{await api("aliases",{method:"POST",body:JSON.stringify({localPart:aliasLocal,domainId:aliasDomain,targets:aliasTargets.split(",").map(x=>x.trim()).filter(Boolean)})});setAliasLocal("");setAliasTargets("");await loadData();setNotice("Alias created.");});
  }
  function generateTeamPassword() {
    const upper="ABCDEFGHJKLMNPQRSTUVWXYZ", digits="23456789", symbols="!@#$%_-", alphabet=upper+"abcdefghijkmnopqrstuvwxyz"+digits+symbols;
    const bytes=crypto.getRandomValues(new Uint8Array(24));
    const chars=[upper[bytes[0]%upper.length],upper[bytes[1]%upper.length],digits[bytes[2]%digits.length],digits[bytes[3]%digits.length],digits[bytes[4]%digits.length],symbols[bytes[5]%symbols.length]];
    for(let i=6;i<24;i++)chars.push(alphabet[bytes[i]%alphabet.length]);
    for(let i=chars.length-1;i>0;i--){const j=bytes[i]% (i+1);[chars[i],chars[j]]=[chars[j],chars[i]];}
    setTeamPassword(chars.join(""));
    setIssuedPassword("");
  }
  async function addTeamMember(e: React.FormEvent) {
    e.preventDefault();
    await run(async () => {
      const r = await api("team", { method: "POST", body: JSON.stringify({ email: teamEmail, name: teamName, role: teamRole, password: teamPassword }) });
      setIssuedPassword(r.temporaryPassword);
      setTeamEmail("");
      setTeamName("");
      setTeamPassword("");
      await loadData();
      setNotice("Team member created. Copy their temporary password and share it with them securely.");
    });
  }
  async function removeTeamMember(id: string) {
    if (!confirm("Remove this member from the workspace?")) return;
    await run(async () => { await api("team/" + id, { method: "DELETE" }); await loadData(); });
  }
  async function removeAlias(id:string) {
    await run(async()=>{await api("aliases/"+id,{method:"DELETE"});await loadData();});
  }
  async function copy(value:string,key:string) {
    await navigator.clipboard.writeText(value);setCopied(key);setTimeout(()=>setCopied(""));
  }

  if(checking) return <div className="auth-screen"><div className="auth-card">Loading Postline…</div></div>;
  if(!user) return <div className="auth-screen"><form className="auth-card" onSubmit={authenticate}>
    <div className="brand auth-brand"><div className="brand-mark">p.</div><span className="brand-name">postline</span></div>
    <div className="eyebrow">PRIVATE EMAIL INFRASTRUCTURE</div><h1>{mode==="register"?"Create your workspace":"Welcome back"}</h1>
    <p className="subtitle">{mode==="register"?"Set up your Postline control panel.":"Sign in to manage your email domains."}</p>
    {mode==="register"&&<label>Your name<input value={auth.name} onChange={e=>setAuth({...auth,name:e.target.value})} placeholder="Name" autoComplete="name"/></label>}
    <label>Email address<input type="email" required value={auth.email} onChange={e=>setAuth({...auth,email:e.target.value})} placeholder="you@example.com" autoComplete="email"/></label>
    {mode==="twofactor"?<label>Authenticator or recovery code<input autoComplete="one-time-code" maxLength={14} required value={totpCode} onChange={e=>setTotpCode(e.target.value.toUpperCase().replace(/[^A-Z0-9-]/g,""))} placeholder="000000 or XXXX-XXXX-XXXX"/></label>:<label>Password<input type="password" required minLength={mode==="register"?8:undefined} value={auth.password} onChange={e=>setAuth({...auth,password:e.target.value})} placeholder={mode==="register"?"At least 8 characters":"Your password"} autoComplete={mode==="register"?"new-password":"current-password"}/></label>}
    {error&&<div className="error">{error}</div>}
    <button className="primary full" disabled={busy}>{busy?<LoaderCircle size={15} className="spin"/>:mode==="register"?"Create account":mode==="twofactor"?"Verify code":"Sign in"}</button>
    {mode==="login"&&<button type="button" className="secondary full" disabled={busy||!auth.email.trim()} onClick={startPasskeyLogin}>Sign in with a passkey</button>}
    <div className="auth-switch">{mode==="twofactor"?"Using a different method?":mode==="register"?"Already have an account?":"New to Postline?"} <button type="button" onClick={()=>{setMode(mode==="register"||mode==="twofactor"?"login":"register");setLoginChallenge("");setTotpCode("");setError("");}}>{mode==="register"||mode==="twofactor"?"Back to sign in":"Create account"}</button></div>
    <div className="auth-foot"><Lock size={12}/> Passwords: 8+ characters, 2 capitals, 3 numbers and 1 symbol. Securely hashed.</div>
  </form></div>;

  const nav = [
    {label:"Overview" as Section,icon:Activity},{label:"Mailboxes" as Section,icon:Inbox},
    {label:"Aliases & forwarding" as Section,icon:Send},{label:"Domains" as Section,icon:Globe2},
    {label:"Team" as Section,icon:Users},{label:"Security" as Section,icon:ShieldAlert},{label:"Settings" as Section,icon:Settings}
  ];
  const title=section==="Overview"?"Your email workspace":section;
  const descriptions:Record<Section,string> = {
    "Overview":"A clear view of your domains, mailboxes and service health.",
    "Mailboxes":"Create and manage the inboxes hosted on your domains.",
    "Aliases & forwarding":"Route extra addresses to the right inboxes.",
    "Domains":"Verify ownership and configure mail DNS records.",
    "Team":"Control who can manage this organisation.",
    "Security":"Review account protection and mail policies.",
    "Settings":"Manage organisation preferences and defaults."
  };
  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark">p.</div><span className="brand-name">postline</span></div>
      <div className="workspace-label">Workspace</div>
      <nav className="nav">{nav.map(({label,icon:Icon})=><button key={label} className={section===label?"active":""} onClick={()=>{setSection(label);setNotice("");setError("");}}><Icon size={16}/><span className="nav-label">{label}</span></button>)}</nav>
      <div className="sidebar-bottom"><div className="profile"><div className="avatar">{(user.name||user.email)[0].toUpperCase()}</div><div className="profile-copy">{user.name||user.email}<small>{user.role} · Workspace owner</small></div></div></div>
    </aside>
    <main className="main">
      <header className="topbar"><div className="breadcrumb">Workspace <span style={{color:"#4c5565"}}>/</span> {section}</div><div className="top-actions"><span className="status">● DATABASE CONNECTED</span><button className="secondary" onClick={loadData} title="Refresh"><RefreshCw size={14}/></button><button className="secondary" onClick={logout} title="Sign out"><LogOut size={14}/></button></div></header>
      <div className="content">
        <div className="page-head"><div><div className="eyebrow">POSTLINE CONTROL CENTER</div><h1>{title}</h1><div className="subtitle">{descriptions[section]}</div></div></div>
        {error&&<div className="error">{error}</div>}{notice&&<div className="notice">{notice}</div>}
        {section==="Overview"&&<>
          <div className="cards">
            <div className="stat-card"><div className="stat-label">DOMAINS</div><div className="stat-value">{domains.length}</div><div className="stat-foot">{domains.filter(d=>d.status==="VERIFIED").length} verified</div></div>
            <div className="stat-card"><div className="stat-label">MAILBOXES</div><div className="stat-value">{mailboxes.length}</div><div className="stat-foot">Stored in Postline database</div></div>
            <div className="stat-card"><div className="stat-label">ALIASES</div><div className="stat-value">{aliases.length}</div><div className="stat-foot">Configured forwarding addresses</div></div>
          </div>
          <div className="notice"><strong>Mail delivery is not enabled yet.</strong> Account management, domain verification, mailbox records and aliases now use the live database. Inbound mailbox storage and outbound sending still need the mail transport layer.</div>
          <section className="panel"><div className="panel-head"><div><div className="panel-title">Your domains</div><div className="panel-sub">Domains managed by this workspace</div></div><button className="secondary" onClick={()=>setSection("Domains")}>Manage <ArrowUpRight size={12}/></button></div>
            {domains.length===0?<div className="empty">No domains yet. Add one to get started.</div>:domains.map(d=><div className="domain-row" key={d.id}><div><div className="domain-name">{d.name}</div><div className="domain-meta">{d.status==="VERIFIED"?"Ownership verified":"Awaiting DNS verification"}</div></div><span className={"pill "+(d.status!=="VERIFIED"?"pending":"")}>{d.status}</span></div>)}
          </section>
        </>}
        {section==="Domains"&&<div className="stack">
          <section className="panel"><div className="panel-head"><div><div className="panel-title">Add a domain</div><div className="panel-sub">Register a domain you own, then prove ownership with a TXT record.</div></div><Globe2 size={17} color="#a7f36b"/></div><form className="inline-form" onSubmit={addDomain}><input value={domainName} onChange={e=>setDomainName(e.target.value)} placeholder="example.com" required/><button className="primary" disabled={busy}><Plus size={14}/> Add domain</button></form></section>
          <section className="panel"><div className="panel-title">Your domains</div>{domains.length===0?<div className="empty">No domains registered.</div>:domains.map(d=><div className="domain-card" key={d.id}><div className="domain-row"><div><div className="domain-name">{d.name}</div><div className="domain-meta">Added {new Date(d.created_at).toLocaleDateString()}</div></div><span className={"pill "+(d.status!=="VERIFIED"?"pending":"")}>{d.status}</span></div>{d.status!=="VERIFIED"&&<div className="dns-box"><div className="domain-meta">Add this DNS record at your domain provider</div><div className="dns-line"><b>Type</b><code>TXT</code></div><div className="dns-line"><b>Name</b><code>{d.dns.name}</code><button className="icon-btn" onClick={()=>copy(d.dns.name,d.id+"n")}>{copied===d.id+"n"?<Check size={13}/>:<Copy size={13}/>}</button></div><div className="dns-line"><b>Value</b><code>{d.dns.value}</code><button className="icon-btn" onClick={()=>copy(d.dns.value,d.id+"v")}>{copied===d.id+"v"?<Check size={13}/>:<Copy size={13}/>}</button></div><button className="secondary verify" onClick={()=>verifyDomain(d.id)} disabled={busy}><RefreshCw size={13}/> Check DNS verification</button></div>}<div className="row-end"><button className="danger-btn" onClick={()=>removeDomain(d.id)}><Trash2 size={13}/> Delete domain</button></div></div>)}</section>
        </div>}
        {section==="Mailboxes"&&<div className="stack">
          <section className="panel"><div className="panel-title">Create mailbox</div><div className="panel-sub">Only verified domains can have mailboxes.</div><form className="inline-form" onSubmit={addMailbox}><input value={mailLocal} onChange={e=>setMailLocal(e.target.value)} placeholder="hello" required/><select value={mailDomain} onChange={e=>setMailDomain(e.target.value)} required><option value="">Select domain</option>{domains.filter(d=>d.status==="VERIFIED").map(d=><option key={d.id} value={d.id}>@{d.name}</option>)}</select><button className="primary" disabled={busy||!domains.some(d=>d.status==="VERIFIED")}><Plus size={14}/> Create</button></form>{temporaryPassword&&<div className="notice password-notice"><b>Temporary mailbox password</b><div className="password-line"><code>{temporaryPassword}</code><button className="icon-btn" onClick={()=>copy(temporaryPassword,"pass")}>{copied==="pass"?<Check size={13}/>:<Copy size={13}/>}</button></div><small>Save this now. It is not shown again.</small></div>}</section>
          <section className="panel"><div className="panel-title">Mailboxes</div>{mailboxes.length===0?<div className="empty">No mailboxes created.</div>:mailboxes.map(m=><div className="domain-row" key={m.id}><div><div className="domain-name">{m.local_part}@{m.domain}</div><div className="domain-meta">{m.display_name||"Mailbox"} · {m.status}</div></div><span className="pill">{m.status}</span></div>)}</section>
        </div>}
        {section==="Aliases & forwarding"&&<div className="stack">
          <section className="panel"><div className="panel-title">Create alias</div><div className="panel-sub">Forwarding rules are stored here. Delivery activates when inbound routing is connected.</div><form className="stack-form" onSubmit={addAlias}><div className="inline-form"><input value={aliasLocal} onChange={e=>setAliasLocal(e.target.value)} placeholder="support" required/><select value={aliasDomain} onChange={e=>setAliasDomain(e.target.value)} required><option value="">Select domain</option>{domains.map(d=><option key={d.id} value={d.id}>@{d.name}</option>)}</select></div><input value={aliasTargets} onChange={e=>setAliasTargets(e.target.value)} placeholder="target@example.com, other@example.com" required/><button className="primary" disabled={busy||!domains.length}><Plus size={14}/> Create alias</button></form></section>
          <section className="panel"><div className="panel-title">Configured aliases</div>{aliases.length===0?<div className="empty">No aliases configured.</div>:aliases.map(a=><div className="domain-row" key={a.id}><div><div className="domain-name">{a.local_part}@{a.domain}</div><div className="domain-meta">Forwards to {a.targets.join(", ")}</div></div><button className="danger-btn" onClick={()=>removeAlias(a.id)}><Trash2 size={13}/> Delete</button></div>)}</section>
        </div>}
        {section==="Team"&&<div className="stack">
          {["OWNER","ADMIN"].includes(user.role)&&<section className="panel"><div className="panel-title">Add a team member</div><div className="panel-sub">Create a login for someone in your workspace and generate a one-time password for them.</div><form className="stack-form" onSubmit={addTeamMember}><div className="inline-form"><input type="text" value={teamName} onChange={e=>setTeamName(e.target.value)} placeholder="Full name"/><input type="email" required value={teamEmail} onChange={e=>setTeamEmail(e.target.value)} placeholder="teammate@example.com"/></div><div className="inline-form"><select value={teamRole} onChange={e=>setTeamRole(e.target.value)}><option value="MEMBER">Member</option>{user.role==="OWNER"&&<option value="ADMIN">Admin</option>}</select><input type="text" required minLength={8} value={teamPassword} onChange={e=>setTeamPassword(e.target.value)} placeholder="8+ chars, 2 capitals, 3 numbers, 1 symbol"/></div><div className="inline-form"><button type="button" className="secondary" onClick={generateTeamPassword}>Generate random password</button><button className="primary" disabled={busy||!teamPassword}>Create team login</button></div></form>{issuedPassword&&<div className="notice password-notice"><b>Temporary login password — copy it now</b><div className="password-line"><code>{issuedPassword}</code><button className="icon-btn" type="button" onClick={()=>copy(issuedPassword,"team-pass")}>{copied==="team-pass"?<Check size={13}/>:<Copy size={13}/>}</button></div><small>The password is stored as a hash and won't be shown again after you leave this page.</small></div>}</section>}
          <section className="panel"><div className="panel-title">Workspace members</div>{team.map(m=><div className="domain-row" key={m.membership_id}><div><div className="domain-name">{m.name||m.email}</div><div className="domain-meta">{m.email}</div></div><div className="member-actions"><span className="pill">{m.role}</span>{m.role!=="OWNER"&&m.id!==user.id&&["OWNER","ADMIN"].includes(user.role)&&<button className="danger-btn" onClick={()=>removeTeamMember(m.membership_id)}><Trash2 size={13}/> Remove</button>}</div></div>)}</section>
        </div>}
        {section==="Security"&&<div className="stack">
          <section className="panel"><div className="panel-head"><div><div className="panel-title">Two-factor authentication</div><div className="panel-sub">Use an authenticator app to protect password sign-ins. {totpEnabled?recoveryCodesRemaining+" recovery codes remaining.":""}</div></div><span className={"pill "+(!totpEnabled?"pending":"")}>{totpEnabled?"ENABLED":"DISABLED"}</span></div>
            {!totpEnabled&&!totpSecret&&<button className="primary" onClick={beginTotpSetup} disabled={busy}>Set up authenticator</button>}
            {totpSecret&&<form className="stack-form" onSubmit={enableTotp}><div className="notice"><b>Authenticator setup key</b><div className="password-line"><code>{totpSecret}</code><button type="button" className="icon-btn" onClick={()=>copy(totpSecret,"totp-secret")}>{copied==="totp-secret"?<Check size={13}/>:<Copy size={13}/>}</button></div><small>In your authenticator app, add an account manually using this key. Choose time-based codes (TOTP).</small></div><label>Six-digit verification code<input inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required value={totpCode} onChange={e=>setTotpCode(e.target.value.replace(/\\D/g,""))} placeholder="000000"/></label><button className="primary" disabled={busy}>Verify and enable 2FA</button></form>}
            {totpEnabled&&<form className="inline-form" onSubmit={disableTotp}><input inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required value={totpCode} onChange={e=>setTotpCode(e.target.value.replace(/\\D/g,""))} placeholder="Current authenticator code"/><button className="danger-btn" disabled={busy}>Disable 2FA</button></form>}
            {recoveryCodes.length>0&&<div className="notice"><b>Save these one-time recovery codes</b><div className="domain-meta">Each code works once if you lose access to your authenticator. They will not be shown again.</div><div className="stack-form">{recoveryCodes.map(code=><code key={code}>{code}</code>)}</div><button type="button" className="secondary" onClick={()=>copy(recoveryCodes.join("\\n"),"recovery-codes")}>{copied==="recovery-codes"?<Check size={13}/>:<Copy size={13}/>} Copy recovery codes</button><button type="button" className="secondary" onClick={()=>setRecoveryCodes([])}>I saved these codes</button></div>}
          </section>
          <section className="panel"><div className="panel-head"><div><div className="panel-title">Passkeys</div><div className="panel-sub">Sign in using a device PIN, fingerprint, face recognition or a security key.</div></div><button className="primary" onClick={addPasskey} disabled={busy}>Add passkey</button></div>
            {securityPasskeys.length===0?<div className="empty">No passkeys registered yet.</div>:securityPasskeys.map((p:any)=><div className="domain-row" key={p.id}><div><div className="domain-name">Passkey</div><div className="domain-meta">Added {new Date(p.created_at).toLocaleDateString()} · {p.device_type||"Authenticator"}{p.backed_up?" · Synced":""}</div></div><button className="danger-btn" onClick={()=>removePasskey(p.id)} disabled={busy}><Trash2 size={13}/> Remove</button></div>)}
          </section>
          <section className="panel"><div className="panel-title">Other protections</div><div className="domain-row"><div><div className="domain-name">Password storage</div><div className="domain-meta">PBKDF2-SHA256 with a unique random salt.</div></div><span className="pill">ENABLED</span></div><div className="domain-row"><div><div className="domain-name">Session cookies</div><div className="domain-meta">Secure, HTTP-only, same-site cookies.</div></div><span className="pill">ENABLED</span></div><div className="domain-row"><div><div className="domain-name">Passkey verification</div><div className="domain-meta">Origin, relying-party ID, challenge and authenticator signature are verified.</div></div><span className="pill">ENABLED</span></div></section>
        </div>}
        {section==="Settings"&&<section className="panel"><div className="panel-title">Workspace settings</div><div className="panel-sub">Workspace: {user.name||user.email}</div><div className="empty">More settings will be added after mail delivery is connected.</div></section>}
        <div className="footer-line"><span>POSTLINE · PRIVATE EMAIL INFRASTRUCTURE</span><span>v0.2.0 · DATABASE CONNECTED</span></div>
      </div>
    </main>
  </div>;
}
