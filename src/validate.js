'use strict';

// Toda entrada é validada: tipo, tamanho e formato. Texto do usuário é dado, não ordem.
const LIMITS = { titleMin: 3, titleMax: 120, bodyMin: 1, bodyMax: 10000, userMax: 40, passMax: 200 };

function cleanText(value, max) {
  if (typeof value !== 'string') return null;
  const text = value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  return text.length <= max ? text : null;
}

function validatePost(input) {
  const title = cleanText(input.title, LIMITS.titleMax);
  const body = cleanText(input.body, LIMITS.bodyMax);
  if (!title || title.length < LIMITS.titleMin) return { error: 'Título deve ter de 3 a 120 caracteres.' };
  if (!body || body.length < LIMITS.bodyMin) return { error: 'Texto do post é obrigatório (máx. 10000 caracteres).' };
  return { title, body };
}

function validateLogin(input) {
  const username = cleanText(input.username, LIMITS.userMax);
  const password = typeof input.password === 'string' && input.password.length <= LIMITS.passMax
    ? input.password : null;
  if (!username || !password) return { error: 'Credenciais inválidas.' };
  return { username, password };
}

function parseId(value) {
  if (!/^[1-9]\d{0,9}$/.test(String(value))) return null;
  return Number(value);
}

module.exports = { validatePost, validateLogin, parseId, LIMITS };
