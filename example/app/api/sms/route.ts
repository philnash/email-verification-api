import { randomInt } from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import { NextResponse, type NextRequest } from "next/server";
import twilio from "twilio";
import { getSecretKey } from "@/app/lib/session";

const COOKIE_NAME = "sms_session";

type SmsRequest =
  | { action: "send"; phone: string }
  | { action: "check"; code: string };

export async function POST(request: NextRequest) {
  const body = (await request.json()) as SmsRequest;

  if (body.action === "send") {
    const phone = body.phone?.trim();
    if (!phone) {
      return NextResponse.json({ ok: false, reason: "Enter a phone number." });
    }

    const code = randomInt(0, 1_000_000).toString().padStart(6, "0");
    const hostname = new URL(request.url).hostname;

    try {
      const client = twilio(
        process.env.TWILIO_ACCOUNT_SID,
        process.env.TWILIO_AUTH_TOKEN,
      );
      await client.messages.create({
        to: phone,
        from: process.env.TWILIO_PHONE_NUMBER,
        body: `Your demo code is ${code}.\n\n@${hostname} #${code}`,
      });
    } catch (error) {
      console.error(error);
      return NextResponse.json({ ok: false, reason: "Couldn't send the SMS." });
    }

    const session = await new SignJWT({ phone, code })
      .setProtectedHeader({ alg: "HS256" })
      .setExpirationTime("10m")
      .sign(getSecretKey());

    const response = NextResponse.json({ ok: true });
    response.cookies.set(COOKIE_NAME, session, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      maxAge: 10 * 60,
    });
    return response;
  }

  if (body.action === "check") {
    const cookie = request.cookies.get(COOKIE_NAME)?.value;
    let expected: string | undefined;
    try {
      if (cookie) {
        const { payload } = await jwtVerify(cookie, getSecretKey());
        expected = typeof payload.code === "string" ? payload.code : undefined;
      }
    } catch {
      // Invalid or expired cookie: fall through.
    }

    if (!expected) {
      return NextResponse.json({
        ok: false,
        reason: "Code expired, send a new one.",
      });
    }

    if (body.code?.trim() !== expected) {
      return NextResponse.json({ ok: false, reason: "Incorrect code." });
    }

    const response = NextResponse.json({ ok: true });
    response.cookies.delete(COOKIE_NAME);
    return response;
  }

  return NextResponse.json(
    { ok: false, reason: "Unknown action." },
    { status: 400 },
  );
}
