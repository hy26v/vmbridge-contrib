import { useState } from "react";
import { toast } from "sonner";
import { HugeiconsIcon } from "@hugeicons/react";
import { ConnectIcon } from "@hugeicons/core-free-icons";
import type { Overview } from "@vmbridge/contracts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@/components/ui/item";
import { useAction } from "@/hooks/use-action";
import { agentNames, cliProxyGuide, ConfirmButton, FormButtons, savedToast } from "./Accounts.tsx";
import { api } from "./api.ts";
import { Section } from "./Page.tsx";
import { Private } from "./Private.tsx";

/** One CLIProxyAPI for Claude and Codex on every VM, reached through VM Bridge. */
export function ModelHub({ overview }: { overview: Overview }) {
  const { modelHub: hub, agents } = overview;
  const [editing, setEditing] = useState(false);
  const action = useAction();
  const saving = useAction();
  const edit = () => {
    saving.setError(null);
    setEditing(true);
  };
  const unsigned = (["claude", "codex"] as const).filter((agent) => !agents.some((profile) => profile.agent === agent && profile.inUse)).map((agent) => agentNames[agent]);
  return (
    <Section
      title="CLIProxyAPI"
      icon={
        <span className="grid size-7 shrink-0 place-items-center rounded-md bg-accent text-muted-foreground ring-1 ring-white/10">
          <HugeiconsIcon icon={ConnectIcon} className="size-4" strokeWidth={1.75} />
        </span>
      }
      actions={
        !hub &&
        !editing && (
          <Button variant="outline" size="lg" className="h-9" onClick={edit}>
            Connect
          </Button>
        )
      }
    >
      <p className="text-sm text-muted-foreground">
        {hub ? "Claude and Codex on the VMs use it instead of the sign-ins below." : "Connect it once, and Claude and Codex on the VMs use it instead of the sign-ins below."} VM Bridge passes their requests on, so it must be
        running, and the API key never goes to a VM. VMs kept separate or with limited internet do not get it and stay on the sign-ins below.
      </p>
      {hub && (
        <Item variant="outline">
          <ItemContent className="min-w-40">
            <ItemTitle className="line-clamp-none wrap-anywhere">
              <Private>{hub.url}</Private>
            </ItemTitle>
            <ItemDescription>For Claude and Codex</ItemDescription>
          </ItemContent>
          <ItemActions>
            <Badge variant="secondary">In use</Badge>
            {!editing && (
              <Button variant="outline" size="sm" disabled={action.busy} onClick={edit}>
                Replace
              </Button>
            )}
            <ConfirmButton
              label="Disconnect"
              title="Disconnect CLIProxyAPI?"
              disabled={action.busy || saving.busy}
              onConfirm={() =>
                void action.run(() => api("/model-hub", { method: "DELETE" })).then((ok) => {
                  if (!ok) return;
                  setEditing(false);
                  toast.success("CLIProxyAPI disconnected.");
                })
              }
            >
              Turns that use it now stop. {unsigned.length ? `VMs can no longer use ${unsigned.join(" and ")} until you add a sign-in. ` : "VMs go back to the sign-ins below. "}
              To use it again, connect it again.
            </ConfirmButton>
          </ItemActions>
        </Item>
      )}
      {action.error && <FieldError>{action.error}</FieldError>}
      {editing && (
        <div className="rise">
          <ModelHubForm action={saving} current={hub?.url} onDone={() => setEditing(false)} />
        </div>
      )}
    </Section>
  );
}

function ModelHubForm({ action, current, onDone }: { action: ReturnType<typeof useAction>; current?: string; onDone: () => void }) {
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(event) => {
        event.preventDefault();
        void action.run(async () => {
          const saved = await api<{ url: string }>("/model-hub", { method: "PUT", body: { url: url.trim(), key } });
          if (!current) toast.success(savedToast);
          else if (saved.url === current) toast.success("Saved. Running answers finish, and the next requests use the new key.");
          else toast.success("Saved. Running answers can finish. VMs switch to the new address when idle. Until then, new requests to the old address fail.");
          onDone();
        });
      }}
    >
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor="model-hub-url">Base URL</FieldLabel>
          <Input id="model-hub-url" className="h-9" inputMode="url" autoComplete="off" spellCheck={false} placeholder="http://localhost:8317" value={url} onChange={(event) => setUrl(event.target.value)} />
          <FieldDescription>
            Enter the address VM Bridge can reach. Use HTTPS unless the address is localhost or a loopback IP. <a href={cliProxyGuide} target="_blank" rel="noreferrer">Setup guide</a>
          </FieldDescription>
        </Field>
        <Field data-invalid={Boolean(action.error)}>
          <FieldLabel htmlFor="model-hub-key">API key</FieldLabel>
          <Input id="model-hub-key" className="h-9" type="password" autoComplete="off" value={key} onChange={(event) => setKey(event.target.value)} />
          <FieldDescription>One of the api-keys in its config, not its management key.</FieldDescription>
        </Field>
      </FieldGroup>
      {action.error && <FieldError className="wrap-anywhere">{action.error}</FieldError>}
      <FormButtons busy={action.busy} disabled={!url.trim() || !key.trim()} label="Check and save" onCancel={onDone} />
    </form>
  );
}
