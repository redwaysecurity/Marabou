import Ajv from 'ajv';

// $data lets one field constrain another at runtime.
const ajv = new Ajv({ $data: true, allErrors: true });

const schema = {
  type: 'object',
  properties: {
    patternSource: { type: 'string' },
    value: { type: 'string', pattern: { $data: '1/patternSource' } },
  },
};

// The compiled validator is the function the request data goes into.
export const validateForm = ajv.compile(schema);
