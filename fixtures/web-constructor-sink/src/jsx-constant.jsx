import { Socket } from 'tinyws';

// NEGATIVE: the element tree embeds only constants.
window.addEventListener('message', (event) => {
  console.log(event.data);
  const caption = 'fixed';
  return new Socket(<svg><title>{caption}</title></svg>);
});
