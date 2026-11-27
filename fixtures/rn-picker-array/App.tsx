import _ from 'lodash';
import { launchImageLibraryAsync } from 'expo-image-picker';

/**
 * Hermetic fixture for the MULTI-SELECT picker consumption idiom (the dominant
 * modern shape, found in the Bluesky app's corpus audit): the awaited picker
 * result's assets are iterated with array methods —
 * `(response.assets ?? []).map(image => image.uri)`. The callback param `image`
 * IS a picked asset, so `image.uri` is user input; bound before use (the pure
 * inline `sink(image.uri)` is a known Jelly limit) it must reach `_.template`.
 */
export async function pickAvatars() {
  const response = await launchImageLibraryAsync({ mediaTypes: ['images'] });
  const uris = (response.assets ?? []).map((image) => {
    const uri = image.uri; // bound before use
    return uri;
  });
  const first = uris[0];
  _.template(first);
}
