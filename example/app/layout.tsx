import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Email Verification API Example",
  description: "An example of the email verification API built with Next.js.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`h-full antialiased`}>
      <head>
        <meta
          httpEquiv="origin-trial"
          content="1e7bf01e82c26a2f1478de9cbba24b1b908d5e7dAgX/KVYa8GT/o7u94CfmUE9gTTw9O+wvnI3jo78p/RhpfTyZouyylTrvyRVUdiP3vAhE/Nx+4xaqaYkkm/t2QAkAAABqeyJvcmlnaW4iOiJodHRwczovL3ZlcmlmeWVtYWlscy52ZXJjZWwuYXBwOjQ0MyIsImZlYXR1cmUiOiJFbWFpbFZlcmlmaWNhdGlvblByb3RvY29sIiwiZXhwaXJ5IjoxODAzOTQ1NjAwfQ=="
        />
      </head>
      <body className="min-h-full flex flex-col">{children}</body>
    </html>
  );
}
