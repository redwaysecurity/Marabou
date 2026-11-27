import * as TabsPrimitive from '@radix-ui/react-tabs';

/**
 * The shadcn/ui shape, verbatim from a real app (formbricks
 * `modules/ui/components/tabs/index.tsx`).
 *
 * `onValueChange` is never named here: it is collected by the REST element and
 * handed on by `{...props}`. Radix's own contract for `Root` then guarantees the
 * invocation — but only if the proof follows the spread and resolves the
 * NAMESPACE import behind `TabsPrimitive.Root`.
 */
export function Tabs({ className, ...props }: any) {
  return <TabsPrimitive.Root data-slot="tabs" className={className} {...props} />;
}

/**
 * The control: this wrapper pulls the prop OUT by name and drops it. The rest
 * element no longer carries it, so nothing may be proven about it.
 */
export function DeadEndTabs({ onValueChange, ...props }: any) {
  void onValueChange;
  return <TabsPrimitive.Root {...props} />;
}

/**
 * The other control: the spread is OVERRIDDEN by a later explicit attribute, so
 * the caller's handler is dropped before it can reach Radix.
 */
export function OverriddenTabs({ ...props }: any) {
  return <TabsPrimitive.Root {...props} onValueChange={() => undefined} />;
}
