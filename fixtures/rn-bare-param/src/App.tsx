import _ from 'lodash';
import { TextInput } from 'react-native';

/**
 * A bare RN handler param IS the user input — `onChangeText` hands the typed
 * string directly, with no event property to anchor on. Jelly gives the param
 * (and its reads) no value-flow var because the arrow is never called, so a
 * direct `_.template(text)` use must be caught by anchoring on the call result.
 */
export default function App() {
  return <TextInput onChangeText={(text) => _.template(text)} />;
}
