// 专属私密圣诞树：照片与祝福用 AES-GCM 加密后放在 public/trees/<id>.json，
// 密钥只在链接 # 后面（浏览器不会把 # 后的内容发给服务器），没有完整链接的人看不到内容。
const b64 = {
  enc(bytes) {
    let s = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) s += String.fromCharCode(...bytes.subarray(i, i + chunk));
    return btoa(s);
  },
  dec(text) {
    const s = atob(text);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  },
};
const toUrl = (t) => t.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromUrl = (t) => t.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (t.length % 4)) % 4);

function cryptoApi() {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error('当前浏览器不支持加密，请用最新版 Edge / Chrome 通过 https 链接打开');
  return c;
}

export function randomTreeId(length = 12) {
  const alphabet = 'abcdefghijkmnpqrstuvwxyz23456789';
  const bytes = cryptoApi().getRandomValues(new Uint8Array(length));
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
}

export async function encryptTree(tree) {
  const c = cryptoApi();
  const rawKey = c.getRandomValues(new Uint8Array(16));
  const iv = c.getRandomValues(new Uint8Array(12));
  const key = await c.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
  const plain = new TextEncoder().encode(JSON.stringify(tree));
  const data = new Uint8Array(await c.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  return { file: { v: 2, enc: 'aes-gcm', iv: b64.enc(iv), data: b64.enc(data) }, key: toUrl(b64.enc(rawKey)) };
}

export async function decryptTree(file, keyText) {
  if (file?.v !== 2) return file;
  if (!keyText) throw new Error('这是私密圣诞树，链接不完整（缺少 # 后面的密钥），请复制完整链接再打开');
  const c = cryptoApi();
  try {
    const key = await c.subtle.importKey('raw', b64.dec(fromUrl(keyText)), 'AES-GCM', false, ['decrypt']);
    const plain = await c.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(file.iv) }, key, b64.dec(file.data));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    throw new Error('密钥不对，打不开这棵私密圣诞树，请确认链接完整');
  }
}

export function keyFromHash(hash = globalThis.location?.hash || '') {
  const m = /(?:^#|&)k=([A-Za-z0-9_-]+)/.exec(hash);
  return m ? m[1] : '';
}
