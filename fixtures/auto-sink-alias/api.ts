import axios from 'axios';

/**
 * App HTTP-client wrapper with DETACHED, LOWERCASE methods returned from a
 * factory — the shape the manual `sinkAliases` (uppercase GET/POST) would miss
 * and Jelly's value-flow can't trace through. Auto-detection proves the receiver
 * routes through this wrapper (a factory call, or a same-file var bound to one)
 * and anchors the sink on the URL argument — WITHOUT any per-spec config.
 */
export const Client = (baseURL: string) => {
  const api = axios.create({ baseURL });
  return { get: api.get, post: api.post };
};
