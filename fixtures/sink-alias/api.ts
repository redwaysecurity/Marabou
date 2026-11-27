import axios from 'axios';

/**
 * App-local HTTP client wrapper — the pattern real RN apps use. `GET` is a
 * DETACHED reference to the axios instance method (`api.get`), returned from a
 * factory. Jelly's value-flow does NOT connect a caller's `Api(base).GET(url)`
 * argument to `axios.get`'s parameter through this factory + property alias, so
 * taint can't reach the deep axios sink — which is exactly what the `sinkAliases`
 * mechanism bridges by anchoring the sink on the `GET(url)` call argument.
 */
export const Api = (baseURL: string) => {
  const api = axios.create({ baseURL });
  return {
    GET: api.get,
    POST: api.post,
  };
};
