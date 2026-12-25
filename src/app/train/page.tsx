import type { Metadata } from "next";
import { Trainer } from "./Trainer";

export const metadata: Metadata = {
  title: "The door test — Bouncer",
  description: "Twelve rounds built from documented consent-phishing and device-code attacks. Allow or deny?",
};

export default function TrainPage() {
  return (
    <div className="mx-auto max-w-[1240px] px-5 pb-10 pt-10 sm:px-8">
      <p className="kicker">Twelve rounds · built from documented attacks · two minutes</p>
      <h1 className="display mt-3 text-[clamp(2.8rem,7vw,5.4rem)]">The door test</h1>
      <Trainer />
    </div>
  );
}
