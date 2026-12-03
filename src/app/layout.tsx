import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Postline — Email, on your domain",
  description: "A home for every inbox and domain you manage.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}