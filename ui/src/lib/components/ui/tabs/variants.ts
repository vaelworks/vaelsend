import { tv, type VariantProps } from "tailwind-variants";

export const tabsListVariants = tv({
  base: "rounded-lg p-[3px] h-auto min-h-8 group-data-horizontal/tabs:h-auto group-data-horizontal/tabs:min-h-8 data-[variant=line]:rounded-none group/tabs-list inline-flex w-fit max-w-full flex-wrap items-center justify-center text-muted-foreground group-data-vertical/tabs:h-auto group-data-vertical/tabs:min-h-0 group-data-vertical/tabs:flex-col",
  variants: {
    variant: {
      default: "bg-muted",
      line: "gap-1 bg-transparent",
    },
  },
  defaultVariants: {
    variant: "default",
  },
});

export type TabsListVariant = VariantProps<typeof tabsListVariants>["variant"];
