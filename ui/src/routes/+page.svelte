<script lang="ts">
  import { onMount } from "svelte";
  import ArchiveIcon from "@lucide/svelte/icons/archive";
  import ChevronDownIcon from "@lucide/svelte/icons/chevron-down";
  import ChevronRightIcon from "@lucide/svelte/icons/chevron-right";
  import EyeIcon from "@lucide/svelte/icons/eye";
  import FileTextIcon from "@lucide/svelte/icons/file-text";
  import HistoryIcon from "@lucide/svelte/icons/history";
  import KeyRoundIcon from "@lucide/svelte/icons/key-round";
  import LayersIcon from "@lucide/svelte/icons/layers";
  import LayoutDashboardIcon from "@lucide/svelte/icons/layout-dashboard";
  import LogOutIcon from "@lucide/svelte/icons/log-out";
  import MapPinIcon from "@lucide/svelte/icons/map-pin";
  import MenuIcon from "@lucide/svelte/icons/menu";
  import RotateCcwIcon from "@lucide/svelte/icons/rotate-ccw";
  import ScrollTextIcon from "@lucide/svelte/icons/scroll-text";
  import SearchIcon from "@lucide/svelte/icons/search";
  import ServerIcon from "@lucide/svelte/icons/server";

  import {
    AdminApiError,
    createAdminClient,
    type AdminClient,
  } from "$lib/api/adminClient";
  import {
    canEdit,
    canReplay,
    type AdminRole,
    type AdminSession,
    type AuditItem,
    type Destination,
    type DestinationKind,
    type HistoryItem,
    type Provider,
    type QueueItem,
    type RetentionConfig,
    type Template,
    type UpdateDestinationRequest,
    type UpdateProviderRequest,
    type UpdateTemplateRequest,
  } from "$lib/api/types";
  import {
    deriveVolume,
    historyScope,
    outcomeTotals,
    sumVolume,
  } from "$lib/analytics";
  import { SIMULATION_ONLY } from "$lib/env";
  import { templateVariablesOf } from "$lib/templateVars";
  import { Badge } from "$lib/components/ui/badge/index.js";
  import * as Button from "$lib/components/ui/button/index.js";
  import * as Card from "$lib/components/ui/card/index.js";
  import * as Dialog from "$lib/components/ui/dialog/index.js";
  import { Input } from "$lib/components/ui/input/index.js";
  import { Label } from "$lib/components/ui/label/index.js";
  import * as Select from "$lib/components/ui/select/index.js";
  import * as Separator from "$lib/components/ui/separator/index.js";
  import * as Sheet from "$lib/components/ui/sheet/index.js";
  import { Switch } from "$lib/components/ui/switch/index.js";
  import * as Table from "$lib/components/ui/table/index.js";
  import * as Tabs from "$lib/components/ui/tabs/index.js";
  import { Textarea } from "$lib/components/ui/textarea/index.js";
  import VolumeChart from "$lib/components/VolumeChart.svelte";

  type View =
    | "overview"
    | "history"
    | "destinations"
    | "providers"
    | "templates"
    | "queue"
    | "retention"
    | "audit";
  type ClientMode = "simulation" | "live";

  const NAV: { id: View; label: string; icon: typeof LayoutDashboardIcon }[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboardIcon },
    { id: "history", label: "History", icon: HistoryIcon },
    { id: "queue", label: "Queue", icon: LayersIcon },
    { id: "destinations", label: "Destinations", icon: MapPinIcon },
    { id: "providers", label: "Providers", icon: ServerIcon },
    { id: "templates", label: "Templates", icon: FileTextIcon },
    { id: "retention", label: "Retention", icon: ArchiveIcon },
    { id: "audit", label: "Audit", icon: ScrollTextIcon },
  ];

  // Sign-in state. The bearer token lives only in this component state and
  // in the AdminClient instance; it is never written to storage or cookies.
  let mode = $state<ClientMode>("simulation");
  let tokenInput = $state("");
  let simRole = $state<AdminRole>("operator");
  let client = $state<AdminClient | null>(null);
  let session = $state<AdminSession | null>(null);
  let signInError = $state<string | null>(null);
  let signingIn = $state(false);

  // Loaded admin data (from fixtures in simulation, /v1/admin when live).
  let view = $state<View>("overview");
  let mobileNavOpen = $state(false);
  let loading = $state(false);
  let loadError = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let historyItems = $state<HistoryItem[]>([]);
  let queueItems = $state<QueueItem[]>([]);
  let providers = $state<Provider[]>([]);
  let destinations = $state<Destination[]>([]);
  let templates = $state<Template[]>([]);
  let retention = $state<RetentionConfig | null>(null);
  let auditItems = $state<AuditItem[]>([]);

  // History search/filter and drill-down.
  let query = $state("");
  let statusFilter = $state("all");
  let destinationFilter = $state("all");
  let expandedId = $state<string | null>(null);

  // Queue replay confirmation.
  let replayTarget = $state<QueueItem | null>(null);
  let replayOpen = $state(false);
  let replaying = $state(false);

  // Edit drafts (admin only; named references only, never URLs/secrets).
  let providerDraft = $state<Provider | null>(null);
  let destinationDraft = $state<Destination | null>(null);
  let templateDraft = $state<Template | null>(null);
  let retentionDraft = $state<RetentionConfig | null>(null);
  let saving = $state(false);

  // Simulation-only builds (VITE_SIMULATION_ONLY=true) never leave
  // simulation mode: there is no Live tab and no live code path.
  const isSimulation = $derived(SIMULATION_ONLY || mode === "simulation");
  const canEditNow = $derived(session !== null && canEdit(session.role));
  const canReplayNow = $derived(session !== null && canReplay(session.role));
  const volume = $derived(deriveVolume(historyItems));
  const totals = $derived(outcomeTotals(historyItems));
  // Caption figures sum only the plotted 24-hour buckets; the loaded
  // history can span longer, and its scope is disclosed alongside.
  const chartTotals = $derived(sumVolume(volume));
  const loadedScope = $derived(historyScope(historyItems));
  const loadedScopeText = $derived(
    (loadedScope.spanHours > 0
      ? `Loaded history: ${loadedScope.count} deliveries spanning ${loadedScope.spanHours} hours`
      : `Loaded history: ${loadedScope.count} deliveries`) +
      (isSimulation ? " · simulation" : ""),
  );

  const destinationNames = $derived(
    [...new Set(historyItems.map((h) => h.destination))].sort(),
  );

  const filteredHistory = $derived(
    historyItems.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) return false;
      if (destinationFilter !== "all" && item.destination !== destinationFilter)
        return false;
      const q = query.trim().toLowerCase();
      if (!q) return true;
      const haystack = [
        item.id,
        item.destination,
        item.title,
        item.selected_format,
        ...item.tags,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    }),
  );

  const perDestination = $derived.by(() => {
    type Row = {
      name: string;
      kind: string;
      accepted: number;
      rejected: number;
      unknown: number;
      queued: number;
    };
    const byName: Record<string, Row> = {};
    for (const item of historyItems) {
      const row = byName[item.destination] ?? {
        name: item.destination,
        kind: item.destination_kind,
        accepted: 0,
        rejected: 0,
        unknown: 0,
        queued: 0,
      };
      row[item.status] += 1;
      byName[item.destination] = row;
    }
    return Object.values(byName).sort((a, b) => a.name.localeCompare(b.name));
  });

  function formatTime(iso: string): string {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
  }
  function formatHour(iso: string): string {
    const d = new Date(iso);
    return Number.isNaN(d.getTime())
      ? iso
      : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }
  function statusVariant(
    status: string,
  ): "default" | "secondary" | "destructive" | "outline" {
    if (status === "accepted") return "secondary";
    if (status === "rejected") return "destructive";
    if (status === "unknown") return "outline";
    return "outline";
  }
  function severityClass(severity: string): string {
    if (severity === "critical" || severity === "error")
      return "text-[var(--vael-status-danger)]";
    if (severity === "warning") return "text-[var(--vael-status-warn)]";
    return "text-muted-foreground";
  }

  async function signIn(): Promise<void> {
    signInError = null;
    // Simulation never uses a token: there is no token field in that mode.
    const effectiveMode: ClientMode = SIMULATION_ONLY ? "simulation" : mode;
    const token = effectiveMode === "live" ? tokenInput.trim() : "";
    if (effectiveMode === "live" && !token) {
      signInError =
        "Enter the bearer token for this session. It is kept in memory only and never stored.";
      return;
    }
    signingIn = true;
    try {
      const next = createAdminClient({
        mode: effectiveMode,
        token: token || undefined,
      });
      if (effectiveMode === "simulation") {
        next.setSimulationSession({ actor: "ops-lead@local", role: simRole });
      }
      const me = await next.getSession();
      client = next;
      session = me;
      await loadAll();
    } catch (err) {
      // Live failures surface here. There is no fallback to fixtures.
      client = null;
      session = null;
      signInError =
        err instanceof AdminApiError
          ? `${err.message} (error ${err.code}${err.status ? `, HTTP ${err.status}` : ""})`
          : "Sign-in failed. Check the token and that the admin API is reachable on this origin.";
    } finally {
      signingIn = false;
    }
  }

  function signOut(): void {
    if (client) client.setToken(undefined);
    client = null;
    session = null;
    tokenInput = "";
    historyItems = [];
    queueItems = [];
    providers = [];
    destinations = [];
    templates = [];
    retention = null;
    auditItems = [];
    loadError = null;
    notice = null;
    view = "overview";
  }

  async function loadAll(): Promise<void> {
    if (!client) return;
    loading = true;
    loadError = null;
    try {
      const [hist, queue, provs, dests, tpls, ret, audit] = await Promise.all([
        client.listHistory(),
        client.listQueue(),
        client.listProviders(),
        client.listDestinations(),
        client.listTemplates(),
        client.getRetention(),
        client.listAudit(),
      ]);
      historyItems = hist;
      queueItems = queue;
      providers = provs;
      destinations = dests;
      templates = tpls;
      retention = ret;
      retentionDraft = { ...ret };
      auditItems = audit;
      if (!providerDraft && provs[0]) providerDraft = { ...provs[0] };
      if (!destinationDraft && dests[0]) destinationDraft = { ...dests[0] };
      if (!templateDraft && tpls[0])
        templateDraft = { ...tpls[0], variables: [...tpls[0].variables] };
    } catch (err) {
      loadError =
        err instanceof AdminApiError
          ? `Could not load admin data: ${err.message} (${err.code}${err.status ? `, HTTP ${err.status}` : ""}). ${isSimulation ? "" : "No sample data has been substituted."}`
          : "Could not load admin data.";
    } finally {
      loading = false;
    }
  }

  async function confirmReplay(): Promise<void> {
    if (!client || !replayTarget) return;
    replaying = true;
    try {
      const result = await client.replayQueueItem(replayTarget.id);
      notice = `Replay enqueued for ${replayTarget.destination} (${result.queue_id}).`;
      replayOpen = false;
      replayTarget = null;
      await loadAll();
    } catch (err) {
      loadError =
        err instanceof AdminApiError
          ? `Replay failed: ${err.message}`
          : "Replay failed.";
    } finally {
      replaying = false;
    }
  }

  async function saveProvider(): Promise<void> {
    if (!client || !providerDraft) return;
    saving = true;
    try {
      const body: UpdateProviderRequest = {
        name: providerDraft.name,
        kind: providerDraft.kind,
        credential_ref: providerDraft.credential_ref,
        enabled: providerDraft.enabled,
      };
      providerDraft = await client.updateProvider(providerDraft.id, body);
      notice = `Provider ${providerDraft.id} saved.`;
      await loadAll();
    } catch (err) {
      loadError =
        err instanceof AdminApiError
          ? `Save failed: ${err.message}`
          : "Save failed.";
    } finally {
      saving = false;
    }
  }

  async function saveDestination(): Promise<void> {
    if (!client || !destinationDraft) return;
    saving = true;
    try {
      const body: UpdateDestinationRequest = {
        name: destinationDraft.name,
        kind: destinationDraft.kind,
        provider_id: destinationDraft.provider_id,
        routing_ref: destinationDraft.routing_ref,
        enabled: destinationDraft.enabled,
      };
      destinationDraft = await client.updateDestination(
        destinationDraft.id,
        body,
      );
      notice = `Destination ${destinationDraft.id} saved.`;
      await loadAll();
    } catch (err) {
      loadError =
        err instanceof AdminApiError
          ? `Save failed: ${err.message}`
          : "Save failed.";
    } finally {
      saving = false;
    }
  }

  async function saveTemplate(): Promise<void> {
    if (!client || !templateDraft) return;
    saving = true;
    try {
      const body: UpdateTemplateRequest = {
        name: templateDraft.name,
        format: templateDraft.format,
        ...(templateDraft.subject ? { subject: templateDraft.subject } : {}),
        body: templateDraft.body,
        // Recompute from the current subject/body so the declared list
        // always matches what the server validates.
        variables: templateVariablesOf(templateDraft),
      };
      templateDraft = await client.updateTemplate(templateDraft.id, body);
      notice = `Template ${templateDraft.id} saved.`;
      await loadAll();
    } catch (err) {
      loadError =
        err instanceof AdminApiError
          ? `Save failed: ${err.message}`
          : "Save failed.";
    } finally {
      saving = false;
    }
  }

  async function saveRetention(): Promise<void> {
    if (!client || !retentionDraft) return;
    saving = true;
    try {
      retentionDraft = await client.updateRetention({ ...retentionDraft });
      notice = "Retention settings saved.";
      await loadAll();
    } catch (err) {
      loadError =
        err instanceof AdminApiError
          ? `Save failed: ${err.message}`
          : "Save failed.";
    } finally {
      saving = false;
    }
  }

  /** Safe preview: `{{variables}}` are substituted as plain text, never HTML. */
  const SAMPLE_VALUES: Record<string, string> = {
    build: "42",
    environment: "production",
    severity: "info",
    title: "Deploy finished",
    body: "Build 42 is live and serving traffic.",
    tags: "prod, ci",
    accepted: "18",
    rejected: "1",
  };
  function renderPreview(body: string): string {
    return body.replace(
      /\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g,
      (_m, name: string) => SAMPLE_VALUES[name] ?? `{{${name}}}`,
    );
  }
  const templatePreview = $derived(
    templateDraft ? renderPreview(templateDraft.body) : "",
  );
  const draftVariables = $derived(
    templateDraft ? templateVariablesOf(templateDraft) : [],
  );
  const templatePreviewSubject = $derived(
    templateDraft?.subject ? renderPreview(templateDraft.subject) : null,
  );

  function providerName(id: string): string {
    return providers.find((p) => p.id === id)?.name ?? id;
  }
  const KIND_LABEL: Record<DestinationKind, string> = {
    webhook: "Webhook",
    slack: "Slack",
    teams: "Teams",
    discord: "Discord",
  };

  onMount(() => {
    // Simulation is the explicit initial mode; nothing loads until sign-in.
  });
</script>

<svelte:head>
  <title>VaelSend Admin</title>
</svelte:head>

<a class="skip-link" href="#main">Skip to main content</a>

{#if !session}
  <!-- ── Sign-in ─────────────────────────────────────────────────── -->
  <div
    class="flex min-h-screen items-center justify-center bg-[var(--vael-bg-canvas)] px-4 py-10"
  >
    <div class="w-full max-w-md">
      <div class="mb-6 flex items-center gap-3">
        <span
          aria-hidden="true"
          class="grid size-10 place-items-center rounded-md bg-[var(--vael-bg-nav)] text-sm font-bold text-white"
        >
          V
        </span>
        <div>
          <h1 class="text-xl font-semibold tracking-tight">VaelSend Admin</h1>
          <p class="text-muted-foreground text-sm">
            Notification relay — operator console
          </p>
        </div>
      </div>

      <Card.Root>
        <Card.Header>
          <Card.Title>{isSimulation ? "Simulation" : "Sign in"}</Card.Title>
          <Card.Description>
            {#if isSimulation}
              Sample data for exploring the console. Nothing is sent to a
              provider.
            {:else}
              The bearer token is held in memory for this page session only. It
              is never written to cookies or browser storage.
            {/if}
          </Card.Description>
        </Card.Header>
        <Card.Content class="flex flex-col gap-4">
          {#if !SIMULATION_ONLY}
            <Tabs.Root
              bind:value={mode}
              onValueChange={() => (tokenInput = "")}
              aria-label="Data source"
            >
              <Tabs.List class="w-full">
                <Tabs.Trigger value="simulation" class="flex-1">
                  Simulation
                </Tabs.Trigger>
                <Tabs.Trigger value="live" class="flex-1">
                  Live API (/v1/admin)
                </Tabs.Trigger>
              </Tabs.List>
            </Tabs.Root>
          {/if}

          {#if isSimulation}
            {#if !SIMULATION_ONLY}
              <p
                class="text-secondary-foreground rounded-md border border-[var(--vael-border-default)] bg-[var(--vael-bg-sunken)] px-3 py-2 text-sm"
                role="note"
              >
                <strong class="font-semibold">Simulation:</strong> sample data only.
                Choose a role, then open the simulation. Nothing is sent to a provider.
              </p>
            {/if}
            <div class="flex flex-col gap-1.5">
              <Label for="sim-role">Simulation role</Label>
              <Select.Root type="single" bind:value={simRole}>
                <Select.Trigger id="sim-role" class="w-full">
                  <Select.Value placeholder="Select a role" />
                </Select.Trigger>
                <Select.Content>
                  <Select.Item value="viewer" label="Viewer — read only">
                    Viewer — read only
                  </Select.Item>
                  <Select.Item value="operator" label="Operator — can replay">
                    Operator — can replay
                  </Select.Item>
                  <Select.Item
                    value="admin"
                    label="Admin — can edit configuration"
                  >
                    Admin — can edit
                  </Select.Item>
                </Select.Content>
              </Select.Root>
              <p class="text-muted-foreground text-xs">
                Viewer reads · operator can replay queue items · admin edits
                providers, destinations, templates and retention.
              </p>
            </div>
          {:else}
            <p
              class="text-secondary-foreground rounded-md border border-[var(--vael-border-default)] bg-[var(--vael-bg-sunken)] px-3 py-2 text-sm"
              role="note"
            >
              <strong class="font-semibold">Live:</strong> requests go to
              same-origin
              <code class="font-mono">/v1/admin</code>. If the API is
              unreachable sign-in fails — sample data is never substituted
              automatically.
            </p>
          {/if}

          <form
            class="flex flex-col gap-4"
            onsubmit={(e) => {
              e.preventDefault();
              void signIn();
            }}
          >
            {#if !isSimulation}
              <div class="flex flex-col gap-1.5">
                <Label for="bearer-token">Bearer token</Label>
                <div class="relative">
                  <KeyRoundIcon
                    aria-hidden="true"
                    class="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2"
                  />
                  <Input
                    id="bearer-token"
                    type="password"
                    bind:value={tokenInput}
                    autocomplete="off"
                    spellcheck={false}
                    placeholder="Bearer token"
                    class="pl-9"
                  />
                </div>
                <p class="text-muted-foreground text-xs">
                  Memory only — cleared when you sign out or close the page.
                </p>
              </div>
            {/if}

            {#if signInError}
              <p
                role="alert"
                class="rounded-md border border-[var(--vael-status-danger)] bg-[var(--vael-status-danger-tint)] px-3 py-2 text-sm text-[var(--vael-status-danger-on-tint)]"
              >
                {signInError}
              </p>
            {/if}

            <Button.Root type="submit" disabled={signingIn} class="w-full">
              {signingIn
                ? isSimulation
                  ? "Opening…"
                  : "Signing in…"
                : isSimulation
                  ? "Open simulation"
                  : "Sign in"}
            </Button.Root>
          </form>
        </Card.Content>
      </Card.Root>
    </div>
  </div>
{:else}
  <!-- ── App shell: graphite nav + white canvas ──────────────────── -->
  <div class="bg-background flex min-h-screen">
    <!-- Desktop nav -->
    <nav
      aria-label="Admin sections"
      class="sticky top-0 hidden h-screen w-56 shrink-0 flex-col bg-[var(--vael-bg-nav)] text-[var(--vael-text-nav)] md:flex"
    >
      <div class="flex items-center gap-2.5 px-4 pt-5 pb-4">
        <span
          aria-hidden="true"
          class="grid size-8 place-items-center rounded-md bg-white/10 text-sm font-bold text-white"
        >
          V
        </span>
        <div>
          <p class="text-sm leading-tight font-semibold text-white">VaelSend</p>
          <p class="text-xs leading-tight text-[var(--vael-text-nav-muted)]">
            Admin console
          </p>
        </div>
      </div>
      <Separator.Root class="bg-white/10" />
      <ul class="flex flex-col gap-0.5 p-2">
        {#each NAV as item (item.id)}
          <li>
            <button
              type="button"
              aria-current={view === item.id ? "page" : undefined}
              onclick={() => (view = item.id)}
              class="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm transition-colors {view ===
              item.id
                ? 'bg-[var(--vael-bg-nav-active)] font-medium text-white'
                : 'text-[var(--vael-text-nav)] hover:bg-[var(--vael-bg-nav-hover)]'}"
            >
              <item.icon aria-hidden="true" class="size-4 shrink-0" />
              {item.label}
              {#if item.id === "queue" && queueItems.length > 0}
                <span
                  class="tabular ml-auto rounded-full bg-white/15 px-1.5 text-xs"
                >
                  {queueItems.length}
                </span>
              {/if}
            </button>
          </li>
        {/each}
      </ul>
      <div class="mt-auto p-3">
        <div
          class="rounded-md bg-white/5 px-3 py-2.5 text-xs text-[var(--vael-text-nav-muted)]"
        >
          <p class="truncate font-medium text-[var(--vael-text-nav)]">
            {session.actor}
          </p>
          <p class="capitalize">{session.role}</p>
        </div>
        <Button.Root
          variant="ghost"
          size="sm"
          class="mt-2 w-full justify-start text-[var(--vael-text-nav)] hover:bg-[var(--vael-bg-nav-hover)] hover:text-white"
          onclick={signOut}
        >
          <LogOutIcon aria-hidden="true" /> Sign out
        </Button.Root>
      </div>
    </nav>

    <!-- Mobile nav -->
    <Sheet.Root bind:open={mobileNavOpen}>
      <Sheet.Content
        side="left"
        class="w-64 bg-[var(--vael-bg-nav)] text-[var(--vael-text-nav)]"
      >
        <Sheet.Header>
          <Sheet.Title class="text-white">VaelSend Admin</Sheet.Title>
          <Sheet.Description class="text-[var(--vael-text-nav-muted)]">
            {session.actor} · {session.role}
          </Sheet.Description>
        </Sheet.Header>
        <nav
          aria-label="Admin sections"
          class="flex flex-col gap-0.5 px-2 pb-2"
        >
          {#each NAV as item (item.id)}
            <button
              type="button"
              aria-current={view === item.id ? "page" : undefined}
              onclick={() => {
                view = item.id;
                mobileNavOpen = false;
              }}
              class="flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm {view ===
              item.id
                ? 'bg-[var(--vael-bg-nav-active)] font-medium text-white'
                : 'hover:bg-[var(--vael-bg-nav-hover)]'}"
            >
              <item.icon aria-hidden="true" class="size-4 shrink-0" />
              {item.label}
            </button>
          {/each}
        </nav>
        <div class="mt-auto p-3">
          <Button.Root
            variant="ghost"
            size="sm"
            class="w-full justify-start text-[var(--vael-text-nav)] hover:bg-[var(--vael-bg-nav-hover)] hover:text-white"
            onclick={signOut}
          >
            <LogOutIcon aria-hidden="true" /> Sign out
          </Button.Root>
        </div>
      </Sheet.Content>
    </Sheet.Root>

    <div class="flex min-w-0 flex-1 flex-col">
      <!-- Top bar -->
      <header
        class="bg-card sticky top-0 z-30 flex items-center gap-3 border-b border-[var(--vael-border-subtle)] px-4 py-3 sm:px-6"
      >
        <Button.Root
          variant="ghost"
          size="icon"
          class="md:hidden"
          aria-label="Open navigation"
          onclick={() => (mobileNavOpen = true)}
        >
          <MenuIcon aria-hidden="true" />
        </Button.Root>
        <h1 class="text-base font-semibold tracking-tight sm:text-lg">
          {NAV.find((n) => n.id === view)?.label}
        </h1>
        <div class="ml-auto flex items-center gap-2">
          {#if isSimulation}
            <Badge
              variant="outline"
              class="border-[var(--vael-status-warn)] bg-[var(--vael-status-warn-tint)] text-[var(--vael-status-warn-on-tint)]"
            >
              Simulation
            </Badge>
          {:else}
            <Badge variant="outline">Live · /v1/admin</Badge>
          {/if}
          <Badge variant="secondary" class="hidden capitalize sm:inline-flex">
            {session.role}
          </Badge>
          <Button.Root
            variant="outline"
            size="sm"
            disabled={loading}
            onclick={() => void loadAll()}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </Button.Root>
        </div>
      </header>

      <main
        id="main"
        tabindex="-1"
        class="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6"
      >
        {#if loadError}
          <p
            role="alert"
            class="mb-4 rounded-md border border-[var(--vael-status-danger)] bg-[var(--vael-status-danger-tint)] px-3 py-2 text-sm text-[var(--vael-status-danger-on-tint)]"
          >
            {loadError}
          </p>
        {/if}
        {#if notice}
          <p
            role="status"
            class="mb-4 rounded-md border border-[var(--vael-border-default)] bg-[var(--vael-status-success-tint)] px-3 py-2 text-sm text-[var(--vael-status-success-on-tint)]"
          >
            {notice}
          </p>
        {/if}

        {#if view === "overview"}
          <section
            aria-labelledby="overview-heading"
            class="flex flex-col gap-6"
          >
            <div>
              <h2 id="overview-heading" class="text-lg font-semibold">
                Delivery overview
              </h2>
              <p class="text-muted-foreground text-sm">
                {#if isSimulation}
                  Simulation — sample data only.
                {:else}
                  Derived from <code class="font-mono">
                    GET /v1/admin/history
                  </code>.
                {/if}
              </p>
            </div>

            <div class="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Card.Root>
                <Card.Header class="pb-1">
                  <Card.Description>Deliveries (loaded)</Card.Description>
                </Card.Header>
                <Card.Content>
                  <p class="tabular text-2xl font-semibold">{totals.total}</p>
                </Card.Content>
              </Card.Root>
              <Card.Root>
                <Card.Header class="pb-1">
                  <Card.Description>Accepted</Card.Description>
                </Card.Header>
                <Card.Content>
                  <p
                    class="tabular text-2xl font-semibold text-[var(--vael-status-success)]"
                  >
                    {totals.accepted}
                  </p>
                </Card.Content>
              </Card.Root>
              <Card.Root>
                <Card.Header class="pb-1">
                  <Card.Description>Rejected / unknown</Card.Description>
                </Card.Header>
                <Card.Content>
                  <p class="tabular text-2xl font-semibold">
                    <span class="text-[var(--vael-status-danger)]">
                      {totals.rejected}
                    </span>
                    <span class="text-muted-foreground"> / </span>
                    <span class="text-[var(--vael-status-warn)]">
                      {totals.unknown}
                    </span>
                  </p>
                </Card.Content>
              </Card.Root>
              <Card.Root>
                <Card.Header class="pb-1">
                  <Card.Description>Queued now</Card.Description>
                </Card.Header>
                <Card.Content>
                  <p class="tabular text-2xl font-semibold">
                    {queueItems.length}
                  </p>
                </Card.Content>
              </Card.Root>
            </div>

            <Card.Root>
              <Card.Header>
                <Card.Title class="text-base">
                  Volume — last 24 hours (hourly)
                </Card.Title>
                <Card.Description>
                  Last 24 hours by outcome: accepted {chartTotals.accepted} · rejected
                  {chartTotals.rejected}
                  · unknown {chartTotals.unknown} · queued {chartTotals.queued}
                  · {loadedScopeText}
                </Card.Description>
              </Card.Header>
              <Card.Content>
                <VolumeChart points={volume} />
              </Card.Content>
            </Card.Root>

            <div class="grid gap-6 lg:grid-cols-2">
              <Card.Root>
                <Card.Header>
                  <Card.Title class="text-base">
                    Outcomes by destination
                  </Card.Title>
                  <Card.Description>
                    Aligned counts from the loaded history.
                  </Card.Description>
                </Card.Header>
                <Card.Content>
                  <Table.Root class="max-lg:min-w-[540px]">
                    <Table.Header>
                      <Table.Row>
                        <Table.Head>Destination</Table.Head>
                        <Table.Head class="text-right">Accepted</Table.Head>
                        <Table.Head class="text-right">Rejected</Table.Head>
                        <Table.Head class="text-right">Unknown</Table.Head>
                        <Table.Head class="text-right">Queued</Table.Head>
                      </Table.Row>
                    </Table.Header>
                    <Table.Body>
                      {#each perDestination as row (row.name)}
                        <Table.Row>
                          <Table.Cell>
                            <span class="font-medium">{row.name}</span>
                            <span class="text-muted-foreground block text-xs">
                              {KIND_LABEL[row.kind as DestinationKind] ??
                                row.kind}
                            </span>
                          </Table.Cell>
                          <Table.Cell class="tabular text-right">
                            {row.accepted}
                          </Table.Cell>
                          <Table.Cell class="tabular text-right">
                            {row.rejected}
                          </Table.Cell>
                          <Table.Cell class="tabular text-right">
                            {row.unknown}
                          </Table.Cell>
                          <Table.Cell class="tabular text-right">
                            {row.queued}
                          </Table.Cell>
                        </Table.Row>
                      {:else}
                        <Table.Row>
                          <Table.Cell colspan={5} class="text-muted-foreground">
                            No deliveries loaded.
                          </Table.Cell>
                        </Table.Row>
                      {/each}
                    </Table.Body>
                  </Table.Root>
                </Card.Content>
              </Card.Root>

              <Card.Root>
                <Card.Header>
                  <Card.Title class="text-base">
                    Hourly volume (table)
                  </Card.Title>
                  <Card.Description>
                    The same series as the chart, for exact reading.
                  </Card.Description>
                </Card.Header>
                <Card.Content>
                  <div class="max-h-64 overflow-x-auto overflow-y-auto">
                    <Table.Root class="max-lg:min-w-[560px]">
                      <Table.Header>
                        <Table.Row>
                          <Table.Head>Hour</Table.Head>
                          <Table.Head class="text-right">Accepted</Table.Head>
                          <Table.Head class="text-right">Rejected</Table.Head>
                          <Table.Head class="text-right">Unknown</Table.Head>
                          <Table.Head class="text-right">Queued</Table.Head>
                          <Table.Head class="text-right">Total</Table.Head>
                        </Table.Row>
                      </Table.Header>
                      <Table.Body>
                        {#each volume as point, i (point.label + i)}
                          <Table.Row>
                            <Table.Cell class="tabular">
                              {point.label}
                            </Table.Cell>
                            <Table.Cell class="tabular text-right">
                              {point.accepted}
                            </Table.Cell>
                            <Table.Cell class="tabular text-right">
                              {point.rejected}
                            </Table.Cell>
                            <Table.Cell class="tabular text-right">
                              {point.unknown}
                            </Table.Cell>
                            <Table.Cell class="tabular text-right">
                              {point.queued}
                            </Table.Cell>
                            <Table.Cell class="tabular text-right font-medium">
                              {point.total}
                            </Table.Cell>
                          </Table.Row>
                        {/each}
                      </Table.Body>
                    </Table.Root>
                  </div>
                </Card.Content>
              </Card.Root>
            </div>
          </section>
        {:else if view === "history"}
          <section
            aria-labelledby="history-heading"
            class="flex flex-col gap-4"
          >
            <div>
              <h2 id="history-heading" class="text-lg font-semibold">
                Delivery history
              </h2>
              <p class="text-muted-foreground text-sm">
                Searchable — open a row for its delivery timeline.
              </p>
            </div>

            <div class="flex flex-col gap-2 sm:flex-row sm:items-end">
              <div class="flex flex-1 flex-col gap-1.5">
                <Label for="history-search">Search</Label>
                <div class="relative">
                  <SearchIcon
                    aria-hidden="true"
                    class="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2"
                  />
                  <Input
                    id="history-search"
                    type="search"
                    bind:value={query}
                    placeholder="Destination, title, tag, id…"
                    class="pl-9"
                  />
                </div>
              </div>
              <div class="flex flex-col gap-1.5">
                <Label for="status-filter">Status</Label>
                <Select.Root type="single" bind:value={statusFilter}>
                  <Select.Trigger id="status-filter" class="w-40">
                    <Select.Value placeholder="All statuses" />
                  </Select.Trigger>
                  <Select.Content>
                    <Select.Item value="all" label="All statuses">
                      All statuses
                    </Select.Item>
                    <Select.Item value="accepted" label="Accepted">
                      Accepted
                    </Select.Item>
                    <Select.Item value="rejected" label="Rejected">
                      Rejected
                    </Select.Item>
                    <Select.Item value="unknown" label="Unknown">
                      Unknown
                    </Select.Item>
                    <Select.Item value="queued" label="Queued">
                      Queued
                    </Select.Item>
                  </Select.Content>
                </Select.Root>
              </div>
              <div class="flex flex-col gap-1.5">
                <Label for="dest-filter">Destination</Label>
                <Select.Root type="single" bind:value={destinationFilter}>
                  <Select.Trigger id="dest-filter" class="w-44">
                    <Select.Value placeholder="All destinations" />
                  </Select.Trigger>
                  <Select.Content>
                    <Select.Item value="all" label="All destinations">
                      All destinations
                    </Select.Item>
                    {#each destinationNames as name (name)}
                      <Select.Item value={name} label={name}>
                        {name}
                      </Select.Item>
                    {/each}
                  </Select.Content>
                </Select.Root>
              </div>
            </div>

            <Card.Root>
              <Card.Content class="p-0">
                <Table.Root class="min-w-[760px]">
                  <Table.Caption class="sr-only">
                    Delivery history, {filteredHistory.length} of {historyItems.length}
                    deliveries
                  </Table.Caption>
                  <Table.Header>
                    <Table.Row>
                      <Table.Head class="w-10">
                        <span class="sr-only">Details</span>
                      </Table.Head>
                      <Table.Head>Time</Table.Head>
                      <Table.Head>Destination</Table.Head>
                      <Table.Head>Title</Table.Head>
                      <Table.Head>Severity</Table.Head>
                      <Table.Head>Format</Table.Head>
                      <Table.Head>Status</Table.Head>
                      <Table.Head class="text-right">HTTP</Table.Head>
                    </Table.Row>
                  </Table.Header>
                  <Table.Body>
                    {#each filteredHistory as item (item.id)}
                      <Table.Row>
                        <Table.Cell>
                          <Button.Root
                            variant="ghost"
                            size="icon-sm"
                            aria-expanded={expandedId === item.id}
                            aria-label={expandedId === item.id
                              ? `Hide timeline for ${item.id}`
                              : `Show timeline for ${item.id}`}
                            onclick={() =>
                              (expandedId =
                                expandedId === item.id ? null : item.id)}
                          >
                            {#if expandedId === item.id}<ChevronDownIcon
                                aria-hidden="true"
                              />{:else}<ChevronRightIcon
                                aria-hidden="true"
                              />{/if}
                          </Button.Root>
                        </Table.Cell>
                        <Table.Cell
                          class="tabular text-muted-foreground whitespace-nowrap"
                        >
                          {formatHour(item.created_at)}<span
                            class="block text-xs"
                          >
                            {formatTime(item.created_at).split(",")[0]}
                          </span>
                        </Table.Cell>
                        <Table.Cell>
                          <span class="font-medium">{item.destination}</span>
                          <span class="text-muted-foreground block text-xs">
                            {KIND_LABEL[item.destination_kind] ??
                              item.destination_kind}
                          </span>
                        </Table.Cell>
                        <Table.Cell class="max-w-56">
                          <span class="block truncate">{item.title}</span>
                          {#if item.tags.length > 0}<span
                              class="text-muted-foreground block text-xs"
                            >
                              {item.tags.join(" · ")}
                            </span>{/if}
                        </Table.Cell>
                        <Table.Cell class={severityClass(item.severity)}>
                          {item.severity}
                        </Table.Cell>
                        <Table.Cell class="font-mono text-xs">
                          {item.selected_format}
                        </Table.Cell>
                        <Table.Cell>
                          <Badge variant={statusVariant(item.status)}>
                            {item.status}
                          </Badge>
                        </Table.Cell>
                        <Table.Cell class="tabular text-right">
                          {item.http_status ?? "—"}
                        </Table.Cell>
                      </Table.Row>
                      {#if expandedId === item.id}
                        <Table.Row>
                          <Table.Cell
                            colspan={8}
                            class="bg-[var(--vael-bg-sunken)]"
                          >
                            <div
                              class="grid gap-4 py-1 sm:grid-cols-[1fr_auto]"
                            >
                              <div>
                                <p
                                  class="text-muted-foreground mb-2 text-xs font-semibold tracking-wide uppercase"
                                >
                                  Delivery timeline — {item.id}
                                </p>
                                <ol class="flex flex-col gap-2">
                                  {#each item.timeline as event, i (event.at + event.event + i)}
                                    <li class="flex gap-3 text-sm">
                                      <span
                                        aria-hidden="true"
                                        class="mt-1.5 size-2 shrink-0 rounded-full bg-[var(--vael-accent-solid)]"
                                      ></span>
                                      <span>
                                        <span class="font-medium">
                                          {event.event}
                                        </span>
                                        <span
                                          class="tabular text-muted-foreground"
                                        >
                                          · {formatTime(event.at)}
                                        </span>
                                        {#if event.detail}<span
                                            class="text-muted-foreground block"
                                          >
                                            {event.detail}
                                          </span>{/if}
                                      </span>
                                    </li>
                                  {/each}
                                </ol>
                              </div>
                              <dl class="text-sm">
                                <dt class="text-muted-foreground">Attempts</dt>
                                <dd class="tabular font-medium">
                                  {item.attempts}
                                </dd>
                                {#if item.error_code}
                                  <dt class="text-muted-foreground mt-2">
                                    Error code
                                  </dt>
                                  <dd class="font-mono text-xs">
                                    {item.error_code}
                                  </dd>
                                {/if}
                              </dl>
                            </div>
                          </Table.Cell>
                        </Table.Row>
                      {/if}
                    {:else}
                      <Table.Row>
                        <Table.Cell
                          colspan={8}
                          class="text-muted-foreground py-8 text-center"
                        >
                          No deliveries match the current filters.
                        </Table.Cell>
                      </Table.Row>
                    {/each}
                  </Table.Body>
                </Table.Root>
              </Card.Content>
            </Card.Root>
            <p class="tabular text-muted-foreground text-xs" role="status">
              Showing {filteredHistory.length} of {historyItems.length} deliveries
            </p>
          </section>
        {:else if view === "queue"}
          <section aria-labelledby="queue-heading" class="flex flex-col gap-4">
            <div>
              <h2 id="queue-heading" class="text-lg font-semibold">Queue</h2>
              <p class="text-muted-foreground text-sm">
                Manual replay is confirmed before it runs.{#if !canReplayNow}
                  Requires the operator role or above.{/if}
              </p>
            </div>
            <Card.Root>
              <Card.Content class="p-0">
                <Table.Root class="min-w-[720px]">
                  <Table.Header>
                    <Table.Row>
                      <Table.Head>Enqueued</Table.Head>
                      <Table.Head>Destination</Table.Head>
                      <Table.Head>Title</Table.Head>
                      <Table.Head>Status</Table.Head>
                      <Table.Head class="text-right">Attempts</Table.Head>
                      <Table.Head class="text-right">Next retry</Table.Head>
                      <Table.Head class="text-right">Replay</Table.Head>
                    </Table.Row>
                  </Table.Header>
                  <Table.Body>
                    {#each queueItems as item (item.id)}
                      <Table.Row>
                        <Table.Cell
                          class="tabular text-muted-foreground whitespace-nowrap"
                        >
                          {formatTime(item.enqueued_at)}
                        </Table.Cell>
                        <Table.Cell>
                          <span class="font-medium">
                            {item.destination}
                          </span><span
                            class="text-muted-foreground block text-xs"
                          >
                            {KIND_LABEL[item.destination_kind] ??
                              item.destination_kind}
                          </span>
                        </Table.Cell>
                        <Table.Cell class="max-w-48">
                          <span class="block truncate">
                            {item.title}
                          </span>{#if item.error_code}<span
                              class="text-muted-foreground block font-mono text-xs"
                            >
                              {item.error_code}
                            </span>{/if}
                        </Table.Cell>
                        <Table.Cell>
                          <Badge variant="outline">{item.status}</Badge>
                        </Table.Cell>
                        <Table.Cell class="tabular text-right">
                          {item.attempts}
                        </Table.Cell>
                        <Table.Cell
                          class="tabular text-muted-foreground text-right whitespace-nowrap"
                        >
                          {item.next_retry_at
                            ? formatTime(item.next_retry_at)
                            : "—"}
                        </Table.Cell>
                        <Table.Cell class="text-right">
                          <Button.Root
                            size="sm"
                            variant="outline"
                            disabled={!canReplayNow}
                            title={canReplayNow
                              ? "Replay this item"
                              : "Requires operator role"}
                            onclick={() => {
                              replayTarget = item;
                              replayOpen = true;
                            }}
                          >
                            <RotateCcwIcon aria-hidden="true" /> Replay
                          </Button.Root>
                        </Table.Cell>
                      </Table.Row>
                    {:else}
                      <Table.Row>
                        <Table.Cell
                          colspan={7}
                          class="text-muted-foreground py-8 text-center"
                        >
                          Queue is empty.
                        </Table.Cell>
                      </Table.Row>
                    {/each}
                  </Table.Body>
                </Table.Root>
              </Card.Content>
            </Card.Root>
            {#if !canReplayNow}
              <p class="text-muted-foreground text-sm" role="note">
                Your role ({session.role}) can read the queue but cannot replay
                items. An operator or admin is required.
              </p>
            {/if}
          </section>
        {:else if view === "destinations"}
          <section
            aria-labelledby="destinations-heading"
            class="flex flex-col gap-4"
          >
            <div>
              <h2 id="destinations-heading" class="text-lg font-semibold">
                Destinations
              </h2>
              <p class="text-muted-foreground text-sm">
                Configured by named reference only — this form never asks for a
                URL or a secret value.
              </p>
            </div>
            <div class="grid gap-6 lg:grid-cols-[1fr_380px]">
              <Card.Root>
                <Card.Content class="p-0">
                  <Table.Root>
                    <Table.Header>
                      <Table.Row>
                        <Table.Head>Name</Table.Head><Table.Head>
                          Kind
                        </Table.Head><Table.Head>
                          Provider
                        </Table.Head><Table.Head>
                          Routing reference
                        </Table.Head><Table.Head>Enabled</Table.Head>
                      </Table.Row>
                    </Table.Header>
                    <Table.Body>
                      {#each destinations as dest (dest.id)}
                        <Table.Row>
                          <Table.Cell>
                            <button
                              type="button"
                              class="font-medium underline-offset-4 hover:underline"
                              onclick={() => (destinationDraft = { ...dest })}
                            >
                              {dest.name}
                            </button><span
                              class="text-muted-foreground block font-mono text-xs"
                            >
                              {dest.id}
                            </span>
                          </Table.Cell>
                          <Table.Cell>
                            {KIND_LABEL[dest.kind] ?? dest.kind}
                          </Table.Cell>
                          <Table.Cell class="text-muted-foreground">
                            {providerName(dest.provider_id)}
                          </Table.Cell>
                          <Table.Cell class="font-mono text-xs">
                            {dest.routing_ref}
                          </Table.Cell>
                          <Table.Cell>{dest.enabled ? "Yes" : "No"}</Table.Cell>
                        </Table.Row>
                      {:else}
                        <Table.Row>
                          <Table.Cell colspan={5} class="text-muted-foreground">
                            No destinations loaded.
                          </Table.Cell>
                        </Table.Row>
                      {/each}
                    </Table.Body>
                  </Table.Root>
                </Card.Content>
              </Card.Root>

              {#if destinationDraft}
                <Card.Root>
                  <Card.Header>
                    <Card.Title class="text-base">Edit destination</Card.Title>
                    <Card.Description class="font-mono text-xs">
                      {destinationDraft.id}
                    </Card.Description>
                  </Card.Header>
                  <Card.Content>
                    <form
                      class="flex flex-col gap-3"
                      onsubmit={(e) => {
                        e.preventDefault();
                        void saveDestination();
                      }}
                    >
                      <div class="flex flex-col gap-1.5">
                        <Label for="dest-name">Name</Label>
                        <Input
                          id="dest-name"
                          bind:value={destinationDraft.name}
                          disabled={!canEditNow}
                        />
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="dest-kind">Kind</Label>
                        <Select.Root
                          type="single"
                          bind:value={destinationDraft.kind}
                          disabled={!canEditNow}
                        >
                          <Select.Trigger id="dest-kind" class="w-full">
                            <Select.Value />
                          </Select.Trigger>
                          <Select.Content>
                            <Select.Item value="webhook" label="Webhook">
                              Webhook
                            </Select.Item>
                            <Select.Item value="slack" label="Slack">
                              Slack
                            </Select.Item>
                            <Select.Item value="teams" label="Teams">
                              Teams
                            </Select.Item>
                            <Select.Item value="discord" label="Discord">
                              Discord
                            </Select.Item>
                          </Select.Content>
                        </Select.Root>
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="dest-provider">Provider</Label>
                        <Select.Root
                          type="single"
                          bind:value={destinationDraft.provider_id}
                          disabled={!canEditNow}
                        >
                          <Select.Trigger id="dest-provider" class="w-full">
                            <Select.Value />
                          </Select.Trigger>
                          <Select.Content>
                            {#each providers as p (p.id)}
                              <Select.Item value={p.id} label={p.name}>
                                {p.name}
                              </Select.Item>
                            {/each}
                          </Select.Content>
                        </Select.Root>
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="dest-routing">Routing reference</Label>
                        <Input
                          id="dest-routing"
                          bind:value={destinationDraft.routing_ref}
                          disabled={!canEditNow}
                          class="font-mono text-xs"
                        />
                        <p class="text-muted-foreground text-xs">
                          A name (for example <code class="font-mono">
                            vault:destinations/ops-alerts
                          </code>), never a URL or header value.
                        </p>
                      </div>
                      <div class="flex items-center gap-2">
                        <Switch
                          id="dest-enabled"
                          bind:checked={destinationDraft.enabled}
                          disabled={!canEditNow}
                        />
                        <Label for="dest-enabled">Enabled</Label>
                      </div>
                      <Button.Root
                        type="submit"
                        disabled={!canEditNow || saving}
                      >
                        {saving ? "Saving…" : "Save destination"}
                      </Button.Root>
                      {#if !canEditNow}<p
                          class="text-muted-foreground text-xs"
                          role="note"
                        >
                          Saving requires the admin role.
                        </p>{/if}
                    </form>
                  </Card.Content>
                </Card.Root>
              {/if}
            </div>
          </section>
        {:else if view === "providers"}
          <section
            aria-labelledby="providers-heading"
            class="flex flex-col gap-4"
          >
            <div>
              <h2 id="providers-heading" class="text-lg font-semibold">
                Providers
              </h2>
              <p class="text-muted-foreground text-sm">
                Credentials are referenced by name only. Secret values stay in
                operator config and never reach this page.
              </p>
            </div>
            <div class="grid gap-6 lg:grid-cols-[1fr_380px]">
              <Card.Root>
                <Card.Content class="p-0">
                  <Table.Root>
                    <Table.Header>
                      <Table.Row>
                        <Table.Head>Name</Table.Head><Table.Head>
                          Kind
                        </Table.Head><Table.Head>
                          Credential reference
                        </Table.Head><Table.Head>Enabled</Table.Head>
                      </Table.Row>
                    </Table.Header>
                    <Table.Body>
                      {#each providers as prov (prov.id)}
                        <Table.Row>
                          <Table.Cell>
                            <button
                              type="button"
                              class="font-medium underline-offset-4 hover:underline"
                              onclick={() => (providerDraft = { ...prov })}
                            >
                              {prov.name}
                            </button><span
                              class="text-muted-foreground block font-mono text-xs"
                            >
                              {prov.id}
                            </span>
                          </Table.Cell>
                          <Table.Cell>
                            {KIND_LABEL[prov.kind] ?? prov.kind}
                          </Table.Cell>
                          <Table.Cell class="font-mono text-xs">
                            {prov.credential_ref}
                          </Table.Cell>
                          <Table.Cell>{prov.enabled ? "Yes" : "No"}</Table.Cell>
                        </Table.Row>
                      {:else}
                        <Table.Row>
                          <Table.Cell colspan={4} class="text-muted-foreground">
                            No providers loaded.
                          </Table.Cell>
                        </Table.Row>
                      {/each}
                    </Table.Body>
                  </Table.Root>
                </Card.Content>
              </Card.Root>

              {#if providerDraft}
                <Card.Root>
                  <Card.Header>
                    <Card.Title class="text-base">Edit provider</Card.Title>
                    <Card.Description class="font-mono text-xs">
                      {providerDraft.id}
                    </Card.Description>
                  </Card.Header>
                  <Card.Content>
                    <form
                      class="flex flex-col gap-3"
                      onsubmit={(e) => {
                        e.preventDefault();
                        void saveProvider();
                      }}
                    >
                      <div class="flex flex-col gap-1.5">
                        <Label for="prov-name">Name</Label>
                        <Input
                          id="prov-name"
                          bind:value={providerDraft.name}
                          disabled={!canEditNow}
                        />
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="prov-kind">Kind</Label>
                        <Select.Root
                          type="single"
                          bind:value={providerDraft.kind}
                          disabled={!canEditNow}
                        >
                          <Select.Trigger id="prov-kind" class="w-full">
                            <Select.Value />
                          </Select.Trigger>
                          <Select.Content>
                            <Select.Item value="webhook" label="Webhook">
                              Webhook
                            </Select.Item>
                            <Select.Item value="slack" label="Slack">
                              Slack
                            </Select.Item>
                            <Select.Item value="teams" label="Teams">
                              Teams
                            </Select.Item>
                            <Select.Item value="discord" label="Discord">
                              Discord
                            </Select.Item>
                          </Select.Content>
                        </Select.Root>
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="prov-cred">Credential reference</Label>
                        <Input
                          id="prov-cred"
                          bind:value={providerDraft.credential_ref}
                          disabled={!canEditNow}
                          class="font-mono text-xs"
                        />
                        <p class="text-muted-foreground text-xs">
                          A name (for example <code class="font-mono">
                            vault:providers/slack-ops
                          </code>), never a token or header value.
                        </p>
                      </div>
                      <div class="flex items-center gap-2">
                        <Switch
                          id="prov-enabled"
                          bind:checked={providerDraft.enabled}
                          disabled={!canEditNow}
                        />
                        <Label for="prov-enabled">Enabled</Label>
                      </div>
                      <Button.Root
                        type="submit"
                        disabled={!canEditNow || saving}
                      >
                        {saving ? "Saving…" : "Save provider"}
                      </Button.Root>
                      {#if !canEditNow}<p
                          class="text-muted-foreground text-xs"
                          role="note"
                        >
                          Saving requires the admin role.
                        </p>{/if}
                    </form>
                  </Card.Content>
                </Card.Root>
              {/if}
            </div>
          </section>
        {:else if view === "templates"}
          <section
            aria-labelledby="templates-heading"
            class="flex flex-col gap-4"
          >
            <div>
              <h2 id="templates-heading" class="text-lg font-semibold">
                Templates
              </h2>
              <p class="text-muted-foreground text-sm">
                Edit the body, then check the safe preview. Variables are
                substituted as plain text — preview markup is never rendered as
                HTML.
              </p>
            </div>
            <div
              class="flex flex-wrap gap-2"
              role="group"
              aria-label="Select a template"
            >
              {#each templates as tpl (tpl.id)}
                <Button.Root
                  variant={templateDraft?.id === tpl.id ? "default" : "outline"}
                  size="sm"
                  onclick={() =>
                    (templateDraft = { ...tpl, variables: [...tpl.variables] })}
                >
                  {tpl.name}
                </Button.Root>
              {/each}
            </div>

            {#if templateDraft}
              <div class="grid gap-6 lg:grid-cols-2">
                <Card.Root>
                  <Card.Header>
                    <Card.Title class="text-base">Edit template</Card.Title>
                    <Card.Description class="font-mono text-xs">
                      {templateDraft.id} · {templateDraft.format}
                    </Card.Description>
                  </Card.Header>
                  <Card.Content>
                    <form
                      class="flex flex-col gap-3"
                      onsubmit={(e) => {
                        e.preventDefault();
                        void saveTemplate();
                      }}
                    >
                      <div class="flex flex-col gap-1.5">
                        <Label for="tpl-name">Name</Label>
                        <Input
                          id="tpl-name"
                          bind:value={templateDraft.name}
                          disabled={!canEditNow}
                        />
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="tpl-format">Format</Label>
                        <Select.Root
                          type="single"
                          bind:value={templateDraft.format}
                          disabled={!canEditNow}
                        >
                          <Select.Trigger id="tpl-format" class="w-full">
                            <Select.Value />
                          </Select.Trigger>
                          <Select.Content>
                            <Select.Item value="text" label="Text">
                              Text
                            </Select.Item>
                            <Select.Item value="markdown" label="Markdown">
                              Markdown
                            </Select.Item>
                            <Select.Item value="card" label="Card">
                              Card
                            </Select.Item>
                            <Select.Item value="message" label="Message">
                              Message
                            </Select.Item>
                          </Select.Content>
                        </Select.Root>
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="tpl-subject">Subject (optional)</Label>
                        <Input
                          id="tpl-subject"
                          bind:value={templateDraft.subject}
                          disabled={!canEditNow}
                          placeholder="No subject"
                        />
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="tpl-body">Body</Label>
                        <Textarea
                          id="tpl-body"
                          bind:value={templateDraft.body}
                          disabled={!canEditNow}
                          rows={8}
                          class="font-mono text-sm"
                        />
                        <p class="text-muted-foreground text-xs">
                          Variables: {draftVariables
                            .map((v) => `{{${v}}}`)
                            .join(" ") || "none declared"}
                        </p>
                      </div>
                      <Button.Root
                        type="submit"
                        disabled={!canEditNow || saving}
                      >
                        {saving ? "Saving…" : "Save template"}
                      </Button.Root>
                      {#if !canEditNow}<p
                          class="text-muted-foreground text-xs"
                          role="note"
                        >
                          Saving requires the admin role.
                        </p>{/if}
                    </form>
                  </Card.Content>
                </Card.Root>

                <Card.Root>
                  <Card.Header>
                    <Card.Title class="flex items-center gap-2 text-base">
                      <EyeIcon aria-hidden="true" class="size-4" /> Safe preview
                    </Card.Title>
                    <Card.Description>
                      Sample values substituted; shown as plain text.
                    </Card.Description>
                  </Card.Header>
                  <Card.Content class="flex flex-col gap-3">
                    {#if templatePreviewSubject}
                      <p class="text-sm">
                        <span class="font-medium">Subject:</span>
                        {templatePreviewSubject}
                      </p>
                    {/if}
                    <pre
                      class="tabular rounded-md border border-[var(--vael-border-default)] bg-[var(--vael-bg-sunken)] p-3 text-sm whitespace-pre-wrap"
                      aria-label="Rendered template preview">{templatePreview ||
                        " "}</pre>
                    <p class="text-muted-foreground text-xs">
                      Unknown <code class="font-mono">{"{{variables}}"}</code> are
                      left untouched so gaps stay visible before saving.
                    </p>
                  </Card.Content>
                </Card.Root>
              </div>
            {:else}
              <p class="text-muted-foreground">No templates loaded.</p>
            {/if}
          </section>
        {:else if view === "retention"}
          <section
            aria-labelledby="retention-heading"
            class="flex flex-col gap-4"
          >
            <div>
              <h2 id="retention-heading" class="text-lg font-semibold">
                Retention &amp; archive
              </h2>
              <p class="text-muted-foreground text-sm">
                How long history and audit records are kept, and where aged
                records are archived (by named reference only).
              </p>
            </div>
            {#if retentionDraft}
              <Card.Root class="max-w-xl">
                <Card.Header>
                  <Card.Title class="text-base">Retention settings</Card.Title>
                  <Card.Description>
                    GET/PUT <code class="font-mono">
                      /v1/admin/retention
                    </code>{#if retention?.updated_at}
                      · updated {formatTime(retention.updated_at)}{/if}
                  </Card.Description>
                </Card.Header>
                <Card.Content>
                  <form
                    class="flex flex-col gap-3"
                    onsubmit={(e) => {
                      e.preventDefault();
                      void saveRetention();
                    }}
                  >
                    <div class="grid gap-3 sm:grid-cols-2">
                      <div class="flex flex-col gap-1.5">
                        <Label for="ret-history">
                          History retention (days)
                        </Label>
                        <Input
                          id="ret-history"
                          type="number"
                          min={1}
                          bind:value={retentionDraft.history_retention_days}
                          disabled={!canEditNow}
                        />
                      </div>
                      <div class="flex flex-col gap-1.5">
                        <Label for="ret-audit">Audit retention (days)</Label>
                        <Input
                          id="ret-audit"
                          type="number"
                          min={1}
                          bind:value={retentionDraft.audit_retention_days}
                          disabled={!canEditNow}
                        />
                      </div>
                    </div>
                    <div class="flex items-center gap-2">
                      <Switch
                        id="ret-archive-enabled"
                        bind:checked={retentionDraft.archive_enabled}
                        disabled={!canEditNow}
                      />
                      <Label for="ret-archive-enabled">
                        Archive aged records
                      </Label>
                    </div>
                    <div class="flex flex-col gap-1.5">
                      <Label for="ret-archive-ref">Archive reference</Label>
                      <Input
                        id="ret-archive-ref"
                        bind:value={retentionDraft.archive_ref}
                        disabled={!canEditNow ||
                          !retentionDraft.archive_enabled}
                        class="font-mono text-xs"
                      />
                      <p class="text-muted-foreground text-xs">
                        A name (for example <code class="font-mono">
                          vault:archives/vaelsend-history
                        </code>), never a path or credential.
                      </p>
                    </div>
                    <Button.Root type="submit" disabled={!canEditNow || saving}>
                      {saving ? "Saving…" : "Save retention"}
                    </Button.Root>
                    {#if !canEditNow}<p
                        class="text-muted-foreground text-xs"
                        role="note"
                      >
                        Saving requires the admin role.
                      </p>{/if}
                  </form>
                </Card.Content>
              </Card.Root>
            {:else}
              <p class="text-muted-foreground">No retention settings loaded.</p>
            {/if}
          </section>
        {:else if view === "audit"}
          <section aria-labelledby="audit-heading" class="flex flex-col gap-4">
            <div>
              <h2 id="audit-heading" class="text-lg font-semibold">
                Audit trail
              </h2>
              <p class="text-muted-foreground text-sm">
                Operator actions recorded by the server.
              </p>
            </div>
            <Card.Root>
              <Card.Content class="p-0">
                <Table.Root>
                  <Table.Header>
                    <Table.Row>
                      <Table.Head>Time</Table.Head><Table.Head>
                        Actor
                      </Table.Head><Table.Head>Role</Table.Head><Table.Head>
                        Action
                      </Table.Head><Table.Head>Target</Table.Head><Table.Head>
                        Detail
                      </Table.Head>
                    </Table.Row>
                  </Table.Header>
                  <Table.Body>
                    {#each auditItems as entry (entry.id)}
                      <Table.Row>
                        <Table.Cell
                          class="tabular text-muted-foreground whitespace-nowrap"
                        >
                          {formatTime(entry.at)}
                        </Table.Cell>
                        <Table.Cell>{entry.actor}</Table.Cell>
                        <Table.Cell class="capitalize">{entry.role}</Table.Cell>
                        <Table.Cell class="font-mono text-xs">
                          {entry.action}
                        </Table.Cell>
                        <Table.Cell class="font-mono text-xs">
                          {entry.target}
                        </Table.Cell>
                        <Table.Cell class="text-muted-foreground">
                          {entry.detail ?? "—"}
                        </Table.Cell>
                      </Table.Row>
                    {:else}
                      <Table.Row>
                        <Table.Cell colspan={6} class="text-muted-foreground">
                          No audit entries loaded.
                        </Table.Cell>
                      </Table.Row>
                    {/each}
                  </Table.Body>
                </Table.Root>
              </Card.Content>
            </Card.Root>
          </section>
        {/if}
      </main>

      <footer
        class="text-muted-foreground border-t border-[var(--vael-border-subtle)] px-4 py-3 text-xs sm:px-6"
      >
        {isSimulation
          ? "VaelSend admin · Simulation"
          : "VaelSend admin · Live API"}
      </footer>
    </div>
  </div>

  <!-- Replay confirmation -->
  <Dialog.Root bind:open={replayOpen}>
    <Dialog.Content>
      <Dialog.Header>
        <Dialog.Title>Replay this delivery?</Dialog.Title>
        <Dialog.Description>
          {#if replayTarget}
            <span class="font-medium">{replayTarget.title}</span> to
            <span class="font-medium">{replayTarget.destination}</span> will be enqueued
            again. If the original attempt actually reached the destination, this
            can produce a duplicate.
          {/if}
        </Dialog.Description>
      </Dialog.Header>
      <Dialog.Footer>
        <Button.Root
          variant="outline"
          disabled={replaying}
          onclick={() => (replayOpen = false)}
        >
          Cancel
        </Button.Root>
        <Button.Root
          disabled={replaying || !canReplayNow}
          onclick={() => void confirmReplay()}
        >
          <RotateCcwIcon aria-hidden="true" />
          {replaying ? "Enqueueing…" : "Confirm replay"}
        </Button.Root>
      </Dialog.Footer>
    </Dialog.Content>
  </Dialog.Root>
{/if}
