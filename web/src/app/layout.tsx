import type { Metadata } from "next";
import { JetBrains_Mono, Manrope } from "next/font/google";
import { Shell } from "@/components/Shell";
import { I18nProvider } from "@/lib/i18n";
import "./globals.css";

const sans = Manrope({ variable: "--font-manrope", subsets: ["latin", "latin-ext", "cyrillic"], display: "swap" });
const mono = JetBrains_Mono({ variable: "--font-jbm", subsets: ["latin", "latin-ext", "cyrillic"], display: "swap" });

export const metadata: Metadata = {
  title: "Adrenaline",
  description: "Adrenaline: attack-surface and vulnerability scanner for websites and APIs",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`}>
      <body className="min-h-screen">
        <I18nProvider>
          <Shell>{children}</Shell>
        </I18nProvider>
      </body>
    </html>
  );
}
