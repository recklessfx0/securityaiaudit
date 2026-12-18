import { NextRequest, NextResponse } from "next/server";

const ALLOWED_HOSTS = new Set(["avatars.githubusercontent.com", "secure.gravatar.com"]);

export async function GET(req: NextRequest) {
  let url: URL;
  try {
    url = new URL(req.nextUrl.searchParams.get("src") ?? "");
  } catch {
    return new NextResponse(null, { status: 400 });
  }
  if (url.protocol !== "https:" || !ALLOWED_HOSTS.has(url.hostname)) {
    return new NextResponse(null, { status: 400 });
  }
  const res = await fetch(url, { redirect: "error", cache: "force-cache" });
  return new NextResponse(res.body, { headers: { "content-type": "image/png" } });
}
