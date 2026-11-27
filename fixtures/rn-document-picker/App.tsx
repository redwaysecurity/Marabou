import _ from 'lodash';
import { pick } from '@react-native-documents/picker';

/**
 * Hermetic fixture for the Promise-based document picker. Unlike the callback
 * image picker, the result is an awaited BINDING (`const doc = await pick()`);
 * its `.uri` / `.name` are the user-selected file's path/metadata and must reach
 * the vulnerable `_.template` call. (The document CONTENT is separately caught via
 * RNFS.readFile(doc.uri).)
 */
export async function openDocument() {
  const doc = await pick();
  const uri = doc.uri;
  _.template(uri);
}
