import { NextRequest, NextResponse } from "next/server";
import { scan } from "@/lib/detector";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const text: string = body.text ?? "";

    if (typeof text !== "string") {
      return NextResponse.json({ error: "text must be a string" }, { status: 400 });
    }
    if (text.length > 50_000) {
      return NextResponse.json({ error: "text exceeds maximum length of 50,000 characters" }, { status: 400 });
    }

    const result = scan(text);
    return NextResponse.json(result);
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }
}

export async function GET() {
  return NextResponse.json({
    description: "Prompt Shield scan endpoint",
    method: "POST",
    body: { text: "string (the prompt to scan)" },
    response: {
      isInjection: "boolean",
      confidence: "number (0–1)",
      attackType: "string",
      details: "string",
      ruleMatches: "array",
      heuristics: "object",
      methodScores: "object",
    },
  });
}
