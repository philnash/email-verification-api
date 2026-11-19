// WebOTP API types, missing from TypeScript's DOM lib.
interface CredentialRequestOptions {
  otp?: { transport: string[] };
}

interface OTPCredential extends Credential {
  code: string;
  type: "otp";
}
