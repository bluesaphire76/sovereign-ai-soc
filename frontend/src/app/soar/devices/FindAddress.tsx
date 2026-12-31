"use client";

import { useState, type FormEvent } from "react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseSection,
} from "@/components/enterprise";
import { errorMessage, getJson, sendJson } from "@/lib/api";
import { cx } from "@/lib/semantic-styles";

type Lookup = {
  id: number;
  address: string;
  status: "PENDING" | "DONE";
  result: {
    mac: string | null;
    name: string | null;
    places: { device: string; port: string }[];
    errors: { device: string; error: string }[];
  } | null;
};

const TRIES = 40;

/** Ask the devices behind which port an address is now. */
export default function FindAddress() {
  const [address, setAddress] = useState("");
  const [lookup, setLookup] = useState<Lookup | null>(null);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (searching || !address.trim()) return;

    try {
      setSearching(true);
      setError(null);
      setLookup(null);
      let found = await sendJson<Lookup>("/soar/lookups", "POST", { address: address.trim() });
      for (let attempt = 0; found?.status === "PENDING" && attempt < TRIES; attempt += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
        found = await getJson<Lookup>(`/soar/lookups/${found.id}`);
      }
      if (found?.status !== "DONE") throw new Error("The devices did not answer in time.");
      setLookup(found);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSearching(false);
    }
  }

  const result = lookup?.result;

  return (
    <EnterpriseSection
      title="Find an address"
      description="Asks the devices where a host is connected now."
    >
      <form onSubmit={(event) => void search(event)} className="flex max-w-md gap-2">
        <input
          aria-label="IPv4 address"
          value={address}
          autoComplete="off"
          spellCheck={false}
          placeholder="IPv4 address"
          onChange={(event) => setAddress(event.target.value)}
          className={cx(ENTERPRISE_FIELD_CLASS, "min-w-0 flex-1")}
        />
        <EnterpriseButton type="submit" disabled={searching || !address.trim()}>
          {searching ? "Searching..." : "Find"}
        </EnterpriseButton>
      </form>
      <div aria-live="polite" className="mt-4 max-w-2xl space-y-3 empty:mt-0">
        {error && <EnterpriseErrorState title="The search failed" message={error} />}
        {lookup && result && (
          <EnterpriseFactList
            facts={[
              { label: "Address", value: lookup.address, mono: true },
              ...(result.name ? [{ label: "Name", value: result.name }] : []),
              { label: "MAC address", value: result.mac ?? "Not found", mono: Boolean(result.mac) },
              {
                label: "Connected to",
                value:
                  result.places.map((place) => `${place.device}, port ${place.port}`).join("; ") ||
                  "No device knows it",
              },
              ...result.errors.map((item) => ({ label: item.device, value: item.error })),
            ]}
          />
        )}
      </div>
    </EnterpriseSection>
  );
}
