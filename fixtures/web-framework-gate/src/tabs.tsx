// The app's OWN wrapper around a design-system primitive — the shadcn/ui shape.
// It merely FORWARDS props, so nothing here proves the callback is invoked.
export function Tabs(props: any) {
  return <div {...props} />;
}
