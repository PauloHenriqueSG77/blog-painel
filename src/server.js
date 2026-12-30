'use strict';
const { createApp } = require('./app');

const port = Number(process.env.PORT || 3000);
createApp().listen(port, '127.0.0.1', () => {
  console.log(`Blog rodando em http://127.0.0.1:${port}`);
});
