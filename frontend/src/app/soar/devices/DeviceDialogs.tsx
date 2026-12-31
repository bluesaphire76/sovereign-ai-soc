"use client";

import { useEffect, useState } from "react";
import { Download } from "lucide-react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseField,
  EnterpriseModal,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import FormDialog from "@/components/soar/FormDialog";
import { errorMessage, getJson, sendJson } from "@/lib/api";
import { saveFile } from "@/lib/download";
import type { SoarDevice, SoarSkill } from "@/lib/soar";

function Command({ children }: { children: string }) {
  return (
    <code className="mt-1 block overflow-x-auto rounded-md border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-[13px] text-slate-200">
      {children}
    </code>
  );
}

/** Add a device, or change how the SOC reaches it. */
export function DeviceDialog({
  device,
  skills,
  onClose,
  onSaved,
}: {
  device: SoarDevice | null;
  skills: SoarSkill[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const usable = skills.filter((skill) => skill.enabled);
  const [skillKey, setSkillKey] = useState(device?.skill ?? usable[0]?.key ?? "");
  const skill = skills.find((item) => item.key === skillKey);
  const [name, setName] = useState(device?.name ?? "");
  const [address, setAddress] = useState(device?.address ?? "");
  const [port, setPort] = useState(device ? String(device.port) : "");
  const [username, setUsername] = useState(device?.username ?? "");
  // A MikroTik gets its user from the setup script, a token has no user.
  const asksUsername = skill?.login === "ssh_password";

  async function save() {
    const body = {
      name: name.trim(),
      address: address.trim(),
      ...(port && { port: Number(port) }),
      ...(asksUsername && { username: username.trim() }),
    };
    if (device) await sendJson(`/soar/devices/${device.id}`, "PATCH", body);
    else await sendJson("/soar/devices", "POST", { ...body, skill: skillKey });
    onSaved();
  }

  return (
    <FormDialog
      title={device ? `Edit ${device.name}` : "Add a device"}
      description={
        device
          ? "If the device moved, write its new address: the SOC recognizes it by the key you confirmed."
          : "The SOC first reads the key of the device. It logs in only after you confirm it."
      }
      submitLabel={device ? "Save" : "Add device"}
      disabled={!name.trim() || !address.trim() || !skillKey || (asksUsername && !username.trim())}
      errorTitle="The device was not saved"
      onSubmit={save}
      onClose={onClose}
    >
      {!device && (
        <EnterpriseField label="Type" hint={skill?.description}>
          <select
            value={skillKey}
            onChange={(event) => setSkillKey(event.target.value)}
            className={ENTERPRISE_FIELD_CLASS}
          >
            {usable.map((item) => (
              <option key={item.key} value={item.key}>
                {item.title}
              </option>
            ))}
          </select>
        </EnterpriseField>
      )}
      <EnterpriseField label="Name">
        <input
          value={name}
          maxLength={60}
          onChange={(event) => setName(event.target.value)}
          className={ENTERPRISE_FIELD_CLASS}
        />
      </EnterpriseField>
      <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_9rem]">
        <EnterpriseField label="IPv4 address">
          <input
            value={address}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => setAddress(event.target.value)}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
        <EnterpriseField label="Port">
          <input
            type="number"
            min={1}
            max={65535}
            value={port}
            placeholder={skill ? String(skill.port) : undefined}
            onChange={(event) => setPort(event.target.value)}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
      </div>
      {asksUsername && (
        <EnterpriseField label="User name" hint="A user made for the SOC on this device.">
          <input
            value={username}
            maxLength={32}
            autoComplete="off"
            onChange={(event) => setUsername(event.target.value)}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
      )}
    </FormDialog>
  );
}

/** The administrator recognizes the device before the SOC logs in to it. */
export function IdentityDialog({
  device,
  onClose,
  onSaved,
}: {
  device: SoarDevice;
  onClose: () => void;
  onSaved: () => void;
}) {
  const changed = Boolean(device.identity);
  const certificate = device.identity_seen?.startsWith("certificate");

  async function confirm() {
    await sendJson(`/soar/devices/${device.id}/identity`, "POST", { identity: device.identity_seen });
    onSaved();
  }

  return (
    <FormDialog
      title={`Is this the key of ${device.name}?`}
      submitLabel="Yes, confirm it"
      tone={changed ? "danger" : "primary"}
      errorTitle="The key was not confirmed"
      onSubmit={confirm}
      onClose={onClose}
    >
      {changed && (
        <EnterpriseErrorState
          title="The key is not the one confirmed before"
          message="It changes when the device is replaced or reset. If nobody did that, another machine may be answering at its address: do not confirm."
        />
      )}
      <EnterpriseFactList
        facts={[
          { label: "Address", value: `${device.address}:${device.port}`, mono: true },
          { label: "Key", value: device.identity_seen ?? "-", mono: true },
          ...(changed ? [{ label: "Key before", value: device.identity, mono: true }] : []),
        ]}
      />
      <div className="leading-6 text-slate-400">
        {certificate ? (
          "Compare it with the SHA-256 fingerprint of the certificate in the administration page of the device."
        ) : (
          <>
            Compare it with the key you read from a computer you trust:
            <Command>{`ssh-keyscan -p ${device.port} ${device.address} | ssh-keygen -lf -`}</Command>
          </>
        )}
      </div>
    </FormDialog>
  );
}

type Setup =
  | { kind: "routeros"; script: string; removal_script: string; with_block_list: boolean }
  | { kind: "credential"; what: string; command: string };

const SETUP_FILE = "soc-setup.rsc";
const REMOVAL_FILE = "soc-remove.rsc";

/** What the operator does once on the device, or on the SOC host, to let the SOC in. */
export function SetupDialog({ device, onClose }: { device: SoarDevice; onClose: () => void }) {
  const [setup, setSetup] = useState<Setup | null>(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function create() {
    try {
      setWorking(true);
      setError(null);
      setSetup(await sendJson<Setup>(`/soar/devices/${device.id}/setup`, "POST"));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setWorking(false);
    }
  }

  function save(name: string, text: string) {
    saveFile(new Blob([text], { type: "text/plain" }), name);
  }

  return (
    <EnterpriseModal
      open
      title={`Connect ${device.name}`}
      onClose={onClose}
      className="!w-[min(40rem,calc(100vw-2rem))]"
      actions={
        <>
          <EnterpriseButton onClick={onClose}>Close</EnterpriseButton>
          {!setup && (
            <EnterpriseButton tone="primary" onClick={() => void create()} disabled={working}>
              {working ? "Preparing..." : "Prepare the setup"}
            </EnterpriseButton>
          )}
        </>
      }
    >
      <div className="space-y-4 py-1 leading-6">
        {!setup && device.downloads_list && (
          <>
            <p>
              You import one file on the router. It adds the user <code className="font-mono">{device.username}</code>,
              which can only read
              {device.actions_enabled
                ? ", the list of blocked addresses the router downloads every minute, and the rules that apply it."
                : "."}
            </p>
            {!device.actions_enabled && (
              <p className="text-slate-400">
                To block addresses too, close this window, choose Allow actions and prepare the setup then.
              </p>
            )}
            {device.actions_enabled && device.list_read_at && (
              <p className="text-slate-400">
                This router already reads the list, and goes on with the setup it has until you import the new one.
              </p>
            )}
          </>
        )}
        {!setup && !device.downloads_list && (
          <p>
            You store the password or the token of the SOC on the SOC host. It is encrypted, and only the SOAR executor
            can read it.
          </p>
        )}

        {setup?.kind === "routeros" && (
          <>
            <div className="flex flex-wrap gap-2">
              <EnterpriseButton
                tone="primary"
                icon={<Download aria-hidden="true" className="h-4 w-4" />}
                onClick={() => save(SETUP_FILE, setup.script)}
              >
                Download {SETUP_FILE}
              </EnterpriseButton>
              <EnterpriseButton
                icon={<Download aria-hidden="true" className="h-4 w-4" />}
                onClick={() => save(REMOVAL_FILE, setup.removal_script)}
              >
                Download {REMOVAL_FILE}
              </EnterpriseButton>
            </div>
            <ol className="list-decimal space-y-3 pl-5">
              <li>Save a backup of the router, then upload {SETUP_FILE} to its Files.</li>
              <li>
                Open the terminal of the router and import the file. Do not paste its text: the terminal can lose lines.
                <Command>{`/import file-name=${SETUP_FILE}`}</Command>
              </li>
              <li>
                Delete the file from the router{setup.with_block_list ? ": it contains the token of the list" : ""}.
                <Command>{`/file remove ${SETUP_FILE}`}</Command>
              </li>
              <li>Close this window and press Check.</li>
            </ol>
            <p className="text-slate-400">
              Keep {REMOVAL_FILE}: importing it takes away everything the setup added.
            </p>
          </>
        )}
        {setup?.kind === "credential" && (
          <ol className="list-decimal space-y-3 pl-5">
            <li>On the device, create a user or a token for the SOC only.</li>
            <li>
              On the SOC host, run this command and type the {setup.what} when it asks.
              <Command>{setup.command}</Command>
            </li>
            <li>Close this window and press Check.</li>
          </ol>
        )}
        {error && <EnterpriseErrorState title="The setup is not ready" message={error} />}
      </div>
    </EnterpriseModal>
  );
}

/** The text an AI assistant reads before it asks for an action. */
export function SkillDialog({ skill, onClose }: { skill: SoarSkill; onClose: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    getJson<{ instructions: string }>(`/soar/skills/${skill.key}`)
      .then((data) => active && setText(data.instructions))
      .catch((err) => active && setError(errorMessage(err)));
    return () => {
      active = false;
    };
  }, [skill.key]);

  return (
    <EnterpriseModal
      open
      title={skill.title}
      description="What an AI assistant reads before it asks for an action. The limits are enforced by the SOC, not by this text."
      onClose={onClose}
      className="!w-[min(48rem,calc(100vw-2rem))]"
    >
      {error && <EnterpriseErrorState title="The skill could not be loaded" message={error} />}
      {text === null
        ? !error && <EnterpriseSkeleton label="Loading the skill" rows={6} />
        : <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-6 text-slate-300">{text}</pre>}
    </EnterpriseModal>
  );
}
