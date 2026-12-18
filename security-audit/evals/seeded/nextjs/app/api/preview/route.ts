import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const target = req.nextUrl.searchParams.get("url") ?? "";
  const upstream = await fetch(target, { cache: "no-store" });
  const body = await upstream.text();
  return new NextResponse(body, {
    headers: { "content-type": upstream.headers.get("content-type") ?? "text/plain" },
  });
}
