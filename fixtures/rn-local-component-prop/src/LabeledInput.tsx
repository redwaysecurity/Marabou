import { TextInput } from 'react-native';

/**
 * An ordinary app wrapper. `onTextChange` is the app author's own prop name — no
 * registry could ever list it, and guessing from the name is exactly what the
 * models must not do. But this component is IN the analyzed source, and it hands
 * the prop straight to `<TextInput onChangeText>`, whose React Native guarantee
 * is already modelled. Reading it turns the guess into a proof.
 */
export default function LabeledInput({ label, onTextChange }) {
  return (
    <>
      <Text>{label}</Text>
      <TextInput onChangeText={onTextChange} />
    </>
  );
}
