import _ from 'lodash';
import { TextInput, Button } from 'react-native';

/**
 * A NAMED handler wired to a JSX prop — the dominant shape in real React Native.
 * Nothing in the JavaScript calls `handleInput`; the RN runtime invokes it across
 * the JSI boundary when the user types. Jelly's call graph therefore has no edge
 * to it, the reachability BFS stops at the component, and the finding falls to
 * `used-in-app`.
 *
 * The framework models (`framework/registry.ts`) restore the two edges RN's own
 * contract guarantees: registerComponent → App, and the JSX prop → the handler.
 */
function handleInput(text) {
  _.template(text);
}

function login() {
  // Reached by the same mechanism but with a constant argument — reachable, yet
  // NOT confirmed, because no user input flows here.
  _.template('constant-in-login');
}

export default function App() {
  return (
    <>
      <TextInput onChangeText={handleInput} />
      <Button onPress={login} title="Login" />
    </>
  );
}
