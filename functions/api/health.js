export async function onRequest({ env }) {
  try {
    if (!env.DB) return Response.json({ error: "Database binding DB is missing." }, { status: 503 });
    const row = await env.DB.prepare("SELECT COUNT(*) AS count FROM users").first();
    return Response.json({ ok: true, database: "connected", accounts: row.count }, { headers: { "cache-control": "no-store" } });
  } catch (error) {
    return Response.json({ error: "Health check failed", detail: error instanceof Error ? error.message : "Unknown error" }, { status: 500 });
  }
}
