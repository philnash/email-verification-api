import { SmsForm } from "@/app/sms/sms-form";

export default function SmsPage() {
  return (
    <div className="page">
      <main>
        <h1>Verify a phone number</h1>

        <p>
          Enter your phone number and we&apos;ll text you a code.
        </p>

        <SmsForm />
      </main>
      <footer>
        Demo created by <a href="https://philna.sh/">Phil Nash</a> and{" "}
        <a href="https://resend.com">Resend</a>
      </footer>
    </div>
  );
}
