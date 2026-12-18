<script lang="ts">
  import type { Snippet } from "svelte";
  import * as Tooltip from "$lib/components/ui/tooltip/index.js";
  import "../app.css";

  let { children }: { children?: Snippet } = $props();
</script>

<Tooltip.Provider delayDuration={250}>
  {@render children?.()}
</Tooltip.Provider>
