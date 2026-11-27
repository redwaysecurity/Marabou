'use server';
import yaml from 'js-yaml';

// A Next.js Server Action. Its params cross the client→server boundary, so they
// are attacker-controlled. React's `useActionState` passes (prevState, formData);
// the submitted field is read via `formData.get(...)` and coerced with String().
export async function importConfig(prevState: unknown, formData: FormData): Promise<unknown> {
  const raw = String(formData.get('config')); // SOURCE: server-action form field
  return yaml.load(raw);                        // SINK: js-yaml load (CVE-2025-64718)
}
