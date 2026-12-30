'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MAX_IMAGE_BYTES = 2 * 1024 * 1024; // 2 MB

// Tipo é decidido pelos magic bytes, nunca pela extensão ou pelo nome enviado.
// Arquivo executável renomeado para .png é recusado aqui.
function detectImageType(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;
  if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) {
    return { ext: 'png', contentType: 'image/png' };
  }
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { ext: 'jpg', contentType: 'image/jpeg' };
  }
  if (buffer.toString('ascii', 0, 4) === 'GIF8') return { ext: 'gif', contentType: 'image/gif' };
  if (buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') {
    return { ext: 'webp', contentType: 'image/webp' };
  }
  return null;
}

function saveImage(buffer, uploadsDir) {
  if (!buffer || buffer.length === 0) return { error: 'Imagem vazia.' };
  if (buffer.length > MAX_IMAGE_BYTES) return { error: 'Imagem maior que 2 MB.' };
  const type = detectImageType(buffer);
  if (!type) return { error: 'Arquivo não é uma imagem PNG, JPG, GIF ou WebP válida.' };
  fs.mkdirSync(uploadsDir, { recursive: true });
  // Nome aleatório gerado no servidor: nada do nome original é aproveitado,
  // e o arquivo é servido como imagem, nunca executado.
  const filename = `${crypto.randomBytes(16).toString('hex')}.${type.ext}`;
  fs.writeFileSync(path.join(uploadsDir, filename), buffer);
  return { filename, contentType: type.contentType };
}

const SAFE_FILENAME = /^[a-f0-9]{32}\.(png|jpg|gif|webp)$/;
const CONTENT_TYPES = { png: 'image/png', jpg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp' };

module.exports = { detectImageType, saveImage, MAX_IMAGE_BYTES, SAFE_FILENAME, CONTENT_TYPES };
