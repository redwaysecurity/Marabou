import _ from 'lodash';
import LabeledInput from './LabeledInput';

/**
 * The handler is never called from JavaScript. It is handed to an APP component,
 * which forwards it to a React Native input — so the chain runs
 *   App -> <LabeledInput onTextChange> -> <TextInput onChangeText> -> RN runtime.
 * The middle link is not a framework contract at all; it is only provable by
 * reading LabeledInput. Without that proof the finding stops at `used-in-app`.
 */
function handleInput(text) {
  _.template(text);
}

/** Passed to a prop the wrapper NEVER invokes — must not produce an edge. */
function unusedHandler() {
  _.template('never-invoked-by-the-wrapper');
}

export default function App() {
  return <LabeledInput label="Name" onTextChange={handleInput} onDecorate={unusedHandler} />;
}
