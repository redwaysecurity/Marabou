import express from 'express';
import { validateForm } from './lib/formSchema.js';

const app = express();
app.use(express.json());
// Route → the validator compiled in ANOTHER module: the returned callable's
// argument is the sink, reached across the import.
app.post('/validate', (req, res) => {
  const data = req.body; // user input
  const ok = validateForm(data);
  res.json({ ok });
});
export default app;
