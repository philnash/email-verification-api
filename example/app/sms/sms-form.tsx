"use client";

import { useCallback, useEffect, useRef, useState } from "react";

type Step = "phone" | "code" | "verified";
type SmsResult = { ok: true } | { ok: false; reason: string };

async function postSms(body: object): Promise<SmsResult> {
  try {
    const response = await fetch("/api/sms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return await response.json();
  } catch {
    return { ok: false, reason: "Something went wrong. Please try again." };
  }
}

export function SmsForm() {
  const [step, setStep] = useState<Step>("phone");
  const [phone, setPhone] = useState("");
  const [code, setCode] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const webOtpAbort = useRef<AbortController | null>(null);

  async function sendCode(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setMessage(null);
    const result = await postSms({ action: "send", phone });
    setSubmitting(false);
    if (result.ok) {
      setCode("");
      setStep("code");
    } else {
      setMessage(result.reason);
    }
  }

  const checkCode = useCallback(async (value: string) => {
    // Cancel any pending WebOTP request so the code is only checked once.
    webOtpAbort.current?.abort();
    setSubmitting(true);
    setMessage(null);
    const result = await postSms({ action: "check", code: value });
    setSubmitting(false);
    if (result.ok) {
      setStep("verified");
    } else {
      setMessage(result.reason);
    }
  }, []);

  // While waiting for the code, ask the browser for it via the WebOTP API.
  useEffect(() => {
    if (step !== "code" || !("OTPCredential" in window)) return;

    const controller = new AbortController();
    webOtpAbort.current = controller;

    navigator.credentials
      .get({ otp: { transport: ["sms"] }, signal: controller.signal })
      .then((credential) => {
        const otp = credential as OTPCredential | null;
        if (otp?.code) {
          setCode(otp.code);
          checkCode(otp.code);
        }
      })
      .catch((error) => {
        if (error?.name !== "AbortError") console.error(error);
      });

    return () => controller.abort();
  }, [step, checkCode]);

  return (
    <div className="form-wrapper">
      {step === "phone" && (
        <form onSubmit={sendCode} inert={submitting || undefined}>
          <div className="field">
            <label htmlFor="phone">Phone number</label>
            <input
              type="tel"
              id="phone"
              name="phone"
              autoComplete="none"
              placeholder=""
              required
              value={phone}
              onChange={(event) => setPhone(event.target.value)}
            />
          </div>
          <div className="actions">
            <button type="submit" disabled={submitting} aria-busy={submitting}>
              {submitting && <span className="spinner" aria-hidden="true" />}
              {submitting ? "Sending…" : "Send code"}
            </button>
          </div>
        </form>
      )}

      {step === "code" && (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            checkCode(code);
          }}
          inert={submitting || undefined}
        >
          <p>We sent a code to {phone}.</p>
          <div className="field">
            <label htmlFor="code">Code</label>
            <input
              type="text"
              id="code"
              name="code"
              inputMode="numeric"
              autoComplete="one-time-code"
              required
              value={code}
              onChange={(event) => setCode(event.target.value)}
            />
          </div>
          <div className="actions">
            <button type="submit" disabled={submitting} aria-busy={submitting}>
              {submitting && <span className="spinner" aria-hidden="true" />}
              {submitting ? "Verifying…" : "Verify"}
            </button>
          </div>
        </form>
      )}

      <p role="status" aria-live="polite" className="result">
        {step === "verified" && (
          <span className="result--verified">✓ Phone number verified.</span>
        )}
        {message && (
          <span className="result--not-verified">✗ {message}</span>
        )}
      </p>
    </div>
  );
}
