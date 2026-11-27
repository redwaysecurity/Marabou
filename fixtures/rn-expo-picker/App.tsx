import _ from 'lodash';
import { launchImageLibraryAsync } from 'expo-image-picker';

/**
 * Hermetic fixture for the EXPO Promise picker (expo-image-picker — dominant in
 * modern RN, found via the Bluesky app in the corpus audit). Unlike the callback
 * react-native-image-picker, the result is an awaited binding whose
 * `.assets[i].uri`/`.base64` is user-selected input — direct and via an
 * intermediate binding. It must reach the vulnerable `_.template` call.
 */
export async function pickAvatar() {
  const result = await launchImageLibraryAsync({ mediaTypes: ['images'] });
  const asset = result.assets[0]; // intermediate binding
  const uri = asset.uri; // bound before use (the pure inline `sink(asset.uri)` is a Jelly limit)
  _.template(uri);
}
