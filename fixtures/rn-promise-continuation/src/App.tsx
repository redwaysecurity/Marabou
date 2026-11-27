import React from 'react';
import { TextInput, Button } from 'react-native';
import { renderMessage } from './service';

/**
 * User input enters through `onChangeText` and is handed to a service that
 * defers the actual work to a PROMISE CONTINUATION. Nothing here is unusual —
 * the whole point is that the taint has to survive the async hop in `service.ts`.
 */
export default function App() {
  const [source, setSource] = React.useState('');
  return (
    <>
      <TextInput onChangeText={setSource} />
      <Button title="Render" onPress={() => renderMessage(source)} />
    </>
  );
}
