import { customAlphabet } from 'nanoid/non-secure';

// The size goes to the generator the factory RETURNS (the bundled spec's
// `returnedSinks`); the factory's own argument is the constant alphabet.
const generate = customAlphabet('0123456789abcdef');

export function createDraftId(length) {
  return generate(length);
}
