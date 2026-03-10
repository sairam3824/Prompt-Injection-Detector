import { NextRequest, NextResponse } from "next/server";
import { scan } from "@/lib/detector";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const texts: string[] = body.texts ?? [];

    if (!Array.isArray(texts)) {
      return NextResponse.json({ error: "texts must be an array of strings" }, { status: 400 });
    }
    if (texts.length > 500) {
      return NextResponse.json({ error: "Maximum batch size is 500 items" }, { status: 400 });
    }

    const results = texts.map((text, index) => ({
      index,
      text: typeof text === "string" ? text.slice(0, 1000) : "",
      ...scan(typeof text === "string" ? text : ""),
    }));

    const summary = {
      total: results.length,
      injections: results.filter((r) => r.isInjection).length,
      safe: results.filter((r) => !r.isInjection).length,
    };

    return NextResponse.json({ summary, results });
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }
}
