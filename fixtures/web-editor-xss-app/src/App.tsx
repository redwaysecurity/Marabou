import { useState } from 'react';
import { EditorState, convertToRaw } from 'draft-js';
import { Editor } from 'react-draft-wysiwyg';
import draftToHtml from 'draftjs-to-html';

/**
 * Hermetic fixture: a rich-text editor's user-authored content is serialized to
 * HTML and rendered via dangerouslySetInnerHTML — a stored-XSS gadget the tool
 * should flag. Exercises the editor-content (draftToHtml) source taxonomy.
 */
export function App() {
  const [editorState, setEditorState] = useState(EditorState.createEmpty());

  // SOURCE: the user-authored editor content, serialized to an HTML string.
  const html = draftToHtml(convertToRaw(editorState.getCurrentContent()));

  return (
    <div>
      <Editor editorState={editorState} onEditorStateChange={setEditorState} />
      {/* SINK: user rich text rendered as raw HTML. */}
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </div>
  );
}
