function getCookie(request, name) {
  const raw = request.headers.get("Cookie") || "";
  const item = raw.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}
export async function onRequest({ request, env }) {
  try {
    if (!env.DB) return Response.json({ error: "Database binding DB is missing." }, { status: 503 });
    const sid = getCookie(request, "postline_session");
    if (!sid) return Response.json({ user: null });
    const user = await env.DB.prepare("SELECT u.id,u.email,u.name,m.role FROM sessions s JOIN users u ON u.id=s.user_id JOIN memberships m ON m.user_id=u.id WHERE s.id=? AND s.expires_at>? LIMIT 1").bind(sid, Math.floor(Date.now()/1000)).first();
    return Response.json({ user: user || null }, { headers: { "cache-control": "no-store" } });
  } catch (error) {
    return Response.json({ error: "Session check failed", detail: error instanceof Error ? error.message : "Unknown error" }, { status: 500 });
  }
}
