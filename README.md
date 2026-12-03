# Postline

A multi-tenant custom-domain email hosting platform.

## Current status

This repository is the application foundation, not a live email provider yet. The first milestone establishes the web app, data model, and provider integration boundaries. Real sending and receiving require configured mail infrastructure, DNS, domain verification, and production secrets.

## Planned capabilities

- Webmail: inbox, sent, drafts, folders, search, HTML compose, attachments.
- Domain owner console: domains, DNS setup, mailboxes, aliases, forwarding, team members, policies, and audit history.
- Platform admin: organizations, users, domain oversight, quotas, abuse reports, and delivery logs.

## Stack

- Next.js App Router + TypeScript
- PostgreSQL + Prisma
- Cloudflare integration points for inbound routing, outbound delivery, and object storage

## Run locally

1. Install Node.js 20.9+ and PostgreSQL.
2. Copy `.env.example` to `.env` and set `DATABASE_URL`.
3. Run `npm install`.
4. Run `npm run db:generate` and `npm run db:push`.
5. Run `npm run dev` and open http://localhost:3000.

## Cloudflare Pages

The dashboard preview is configured for a static export. The Cloudflare Pages project uses:

- Build command: `npm run build`
- Output directory: `out`
- Production branch: `main`

## Mail infrastructure

Do not point a production domain's MX records at this project until an inbound mail receiver and durable mailbox storage are deployed and tested. Cloudflare Email Routing by itself forwards/processes inbound mail; it is not a complete IMAP mailbox host. Outbound delivery also needs an enabled provider account and verified sending domains.

See `.env.example` for the provider configuration boundary.