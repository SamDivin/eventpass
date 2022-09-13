import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 4009);
const host = process.env.HOST ?? '0.0.0.0';

const { app } = await createApp();

app.listen(port, host, () => {
  console.log(`[EventPass] Listening on http://${host}:${port}`);
});
