"use client";

import { useState } from "react";
import {
  Inbox, Send, FileText, Archive, Trash2, ShieldAlert, Globe2, Users,
  Settings, LifeBuoy, Plus, Search, Bell, ChevronDown, Mail, ArrowUpRight,
  CheckCircle2, Clock3, Activity, SlidersHorizontal
} from "lucide-react";

type Section = "Overview" | "Mailboxes" | "Aliases & forwarding" | "Domains" | "Team" | "Security" | "Settings";
const navItems = [
  { label: "Overview", icon: Activity },
  { label: "Mailboxes", icon: Inbox },
  { label: "Aliases & forwarding", icon: Send },
  { label: "Domains", icon: Globe2 },
  { label: "Team", icon: Users },
  { label: "Security", icon: ShieldAlert },
  { label: "Settings", icon: Settings },
] as const;

export default function Home() {
  const [section, setSection] = useState<Section>("Overview");
  const [notice, setNotice] = useState("");
  const title = section === "Overview" ? "Your email workspace" : section;
  const descriptions: Record<Section, string> = {
    "Overview": "A clear view of your domains, mailboxes and service health.",
    "Mailboxes": "Create and manage the inboxes hosted on your domains.",
    "Aliases & forwarding": "Route extra addresses to the right inboxes.",
    "Domains": "Verify ownership and configure mail DNS records.",
    "Team": "Control who can manage this organisation.",
    "Security": "Review account protection and mail policies.",
    "Settings": "Manage organisation preferences and defaults."
  };

  function action(label: string) {
    setNotice(label + " is part of the next implementation milestone. No changes have been made yet.");
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark">p.</div><span className="brand-name">postline</span></div>
        <div className="workspace-label">Workspace</div>
        <nav className="nav">
          {navItems.map(({label, icon: Icon}) => (
            <button key={label} className={section === label ? "active" : ""} onClick={() => {setSection(label);setNotice("");}}>
              <Icon size={16}/><span className="nav-label">{label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="profile"><div className="avatar">B</div><div className="profile-copy">Baltmaizes<small>Workspace owner</small></div></div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="breadcrumb">Workspace <span style={{color:"#4c5565"}}>/</span> {section}</div>
          <div className="top-actions"><span className="status">● DEVELOPMENT PREVIEW</span><button className="secondary" aria-label="Notifications"><Bell size={15}/></button><button className="secondary" aria-label="Account menu"><ChevronDown size={14}/></button></div>
        </header>

        <div className="content">
          <div className="page-head">
            <div><div className="eyebrow">POSTLINE CONTROL CENTER</div><h1>{title}</h1><div className="subtitle">{descriptions[section]}</div></div>
            <button className="primary" onClick={() => action(section === "Overview" ? "Add domain" : "Create " + section.toLowerCase())}><Plus size={14} style={{display:"inline",verticalAlign:"middle",marginRight:6}}/>{section === "Overview" ? "Add a domain" : "Create new"}</button>
          </div>

          {notice && <div className="notice">{notice}</div>}

          {section === "Overview" ? (
            <>
              <div className="notice"><strong>Setup status:</strong> The dashboard foundation is ready. Mail delivery and inbox storage are not connected yet. Do not change your domain MX records until inbound mail is deployed.</div>
              <div className="cards">
                <div className="stat-card"><div className="stat-label">CONNECTED DOMAINS</div><div className="stat-value">0</div><div className="stat-foot">Add a domain to begin setup</div></div>
                <div className="stat-card"><div className="stat-label">MAILBOXES</div><div className="stat-value">0</div><div className="stat-foot">No inboxes created yet</div></div>
                <div className="stat-card"><div className="stat-label">MESSAGES PROCESSED</div><div className="stat-value">0</div><div className="stat-foot">Mail provider not connected</div></div>
              </div>
              <div className="grid-two">
                <section className="panel">
                  <div className="panel-head"><div><div className="panel-title">Your domains</div><div className="panel-sub">Domains managed by this workspace</div></div><button className="secondary" onClick={() => setSection("Domains")}>Manage <ArrowUpRight size={12} style={{display:"inline"}}/></button></div>
                  <div className="empty"><Globe2 size={24} style={{margin:"0 auto 10px",opacity:.55}}/><div>No domains added</div><div style={{marginTop:6}}>Your custom email domains will appear here.</div></div>
                </section>
                <section className="panel">
                  <div className="panel-head"><div><div className="panel-title">Recent activity</div><div className="panel-sub">Latest workspace events</div></div><Activity size={16} color="#8791a3"/></div>
                  <div className="activity-row"><div style={{display:"flex",alignItems:"center",gap:10}}><span className="activity-dot"/><span className="activity-copy">Postline workspace created</span></div><span className="activity-time">Just now</span></div>
                  <div className="activity-row"><div style={{display:"flex",alignItems:"center",gap:10}}><span className="activity-dot" style={{background:"#66748a"}}/><span className="activity-copy">Database schema added</span></div><span className="activity-time">Setup</span></div>
                  <div className="activity-row"><div style={{display:"flex",alignItems:"center",gap:10}}><span className="activity-dot" style={{background:"#66748a"}}/><span className="activity-copy">Mail integrations pending</span></div><span className="activity-time">Setup</span></div>
                </section>
              </div>
            </>
          ) : section === "Domains" ? (
            <section className="panel">
              <div className="panel-head"><div><div className="panel-title">Domain management</div><div className="panel-sub">Each domain must be verified before mail can be accepted.</div></div><Globe2 size={17} color="#a7f36b"/></div>
              <div className="empty">No domains yet. Add a domain to generate its verification token and DNS checklist.</div>
              <button className="primary" onClick={() => action("Add domain")}> <Plus size={13} style={{display:"inline",verticalAlign:"middle",marginRight:5}}/> Add domain</button>
            </section>
          ) : section === "Mailboxes" ? (
            <section className="panel"><div className="panel-head"><div><div className="panel-title">Mailboxes</div><div className="panel-sub">Individual inboxes with their own sign-in and storage quota.</div></div><Mail size={17} color="#a7f36b"/></div><div className="empty">No mailboxes created. Add and verify a domain first.</div></section>
          ) : section === "Aliases & forwarding" ? (
            <section className="panel"><div className="panel-title">Aliases & forwarding</div><div className="panel-sub">An alias can deliver to one or more existing mailboxes.</div><div className="empty">No aliases configured.</div></section>
          ) : section === "Team" ? (
            <section className="panel"><div className="panel-title">Workspace members</div><div className="panel-sub">Owners can invite admins and members with limited permissions.</div><div className="domain-row"><div className="domain-left"><div className="avatar">B</div><div><div className="domain-name">Baltmaizes</div><div className="domain-meta">Current workspace owner</div></div></div><span className="pill">OWNER</span></div></section>
          ) : section === "Security" ? (
            <section className="panel"><div className="panel-title">Security overview</div><div className="domain-row"><div className="domain-left"><ShieldAlert size={18} color="#a7f36b"/><div><div className="domain-name">Domain authentication</div><div className="domain-meta">SPF, DKIM and DMARC checks will appear here.</div></div></div><span className="pill pending">NOT CONFIGURED</span></div><div className="domain-row"><div className="domain-left"><CheckCircle2 size={18} color="#a7f36b"/><div><div className="domain-name">Tenant separation</div><div className="domain-meta">Organisation-scoped data model is in place.</div></div></div><span className="pill">FOUNDATION</span></div></section>
          ) : (
            <section className="panel"><div className="panel-title">Workspace settings</div><div className="panel-sub">Preferences, default mailbox quotas and organisation details.</div><div className="empty">Settings controls will be added in the next milestone.</div></section>
          )}
          <div style={{display:"flex",justifyContent:"space-between",marginTop:22,color:"#657083",fontSize:10}}><span>POSTLINE · PRIVATE EMAIL INFRASTRUCTURE</span><span>v0.1.0 · DEVELOPMENT</span></div>
        </div>
      </main>
    </div>
  );
}