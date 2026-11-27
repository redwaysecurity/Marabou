import _ from 'lodash';
import { launchImageLibrary } from 'react-native-image-picker';
import * as RNFS from 'react-native-fs';

/**
 * Hermetic fixture for native file/image input sources. A user-picked image
 * (`response.assets[i].base64`) and a read file (`RNFS.readFile`) are
 * attacker-influenceable input; both must reach the vulnerable `_.template` call.
 */
export function pickImage() {
  launchImageLibrary({ includeBase64: true }, response => {
    const b64 = response.assets[0].base64; // picked image content
    _.template(b64);
  });
}

export async function readPicked(uri: string) {
  const content = await RNFS.readFile(uri, 'base64'); // file content
  _.template(content);
}
