import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json({
    status: "ok",
    service: "postline",
    mailDelivery: process.env.MAIL_PROVIDER !== "disabled" && Boolean(process.env.MAIL_API_TOKEN),
    inboundMail: Boolean(process.env.INBOUND_WEBHOOK_SECRET),
  });
}