const crypto = require("crypto");

const DEFAULT_PASSPHRASE = "assignment-demo-passphrase-change-in-production";

/** Strip whitespace so pasted Base64 (line-wrapped) still decodes reliably */
function normalizeBase64(s) {
  return String(s).replace(/\s+/g, "").trim();
}

function getSymmetricKey(passphrase, length, digest = "sha256") {
  const p = passphrase && String(passphrase).trim() ? String(passphrase) : DEFAULT_PASSPHRASE;
  return crypto.createHash(digest).update(p, "utf8").digest().subarray(0, length);
}

function caesarShift(text, shift, decrypt = false) {
  const s = ((decrypt ? -shift : shift) % 26 + 26) % 26;
  return [...String(text)]
    .map((ch) => {
      if (ch >= "a" && ch <= "z") {
        return String.fromCharCode(((ch.charCodeAt(0) - 97 + s) % 26) + 97);
      }
      if (ch >= "A" && ch <= "Z") {
        return String.fromCharCode(((ch.charCodeAt(0) - 65 + s) % 26) + 65);
      }
      return ch;
    })
    .join("");
}

function encryptAES(plain, passphrase) {
  const key = getSymmetricKey(passphrase, 32);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  const enc = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  return Buffer.concat([iv, enc]).toString("base64");
}

function decryptAES(payloadB64, passphrase) {
  const raw = Buffer.from(normalizeBase64(payloadB64), "base64");
  if (raw.length < 17) throw new Error("Invalid AES payload.");
  const iv = raw.subarray(0, 16);
  const data = raw.subarray(16);
  const key = getSymmetricKey(passphrase, 32);
  try {
    const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
    const dec = Buffer.concat([decipher.update(data), decipher.final()]);
    return dec.toString("utf8");
  } catch {
    throw new Error("AES decryption failed — wrong passphrase, wrong algorithm, or corrupted ciphertext.");
  }
}

function encryptTripleDES(plain, passphrase) {
  const key = getSymmetricKey(passphrase, 24, "sha384");
  const iv = crypto.randomBytes(8);
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  const enc = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  return Buffer.concat([iv, enc]).toString("base64");
}

function decryptTripleDES(payloadB64, passphrase) {
  const raw = Buffer.from(normalizeBase64(payloadB64), "base64");
  if (raw.length < 9) throw new Error("Invalid Triple-DES payload.");
  const iv = raw.subarray(0, 8);
  const data = raw.subarray(8);
  const key = getSymmetricKey(passphrase, 24, "sha384");
  try {
    const decipher = crypto.createDecipheriv("des-ede3-cbc", key, iv);
    const dec = Buffer.concat([decipher.update(data), decipher.final()]);
    return dec.toString("utf8");
  } catch {
    throw new Error("Triple-DES decryption failed — wrong passphrase, wrong algorithm, or corrupted ciphertext.");
  }
}

function rsaEncrypt(plain, publicKeyPem) {
  const buf = Buffer.from(String(plain), "utf8");
  const max = 190;
  if (buf.length > max) {
    throw new Error(`RSA (2048-bit OAEP) supports at most ${max} bytes of plaintext. Use AES for longer text.`);
  }
  return crypto.publicEncrypt(
    { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    buf
  ).toString("base64");
}

function rsaDecrypt(cipherB64, privateKeyPem) {
  const buf = Buffer.from(normalizeBase64(cipherB64), "base64");
  const dec = crypto.privateDecrypt(
    { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    buf
  );
  return dec.toString("utf8");
}

function processRequest(body, rsaKeys) {
  const mode = String(body.mode || "").toLowerCase();
  const algorithm = String(body.algorithm || "").toLowerCase();
  const text = body.text != null ? String(body.text) : "";

  if (mode !== "hash" && !text.trim()) {
    throw new Error("Plaintext cannot be empty.");
  }
  if (mode === "hash" && !text.trim()) {
    throw new Error("Input cannot be empty.");
  }
  if (!algorithm) {
    throw new Error("Select an encryption method.");
  }

  const passphrase = body.passphrase != null ? String(body.passphrase) : "";
  const shift = Math.min(25, Math.max(1, parseInt(body.caesarShift, 10) || 13));

  if (mode === "hash") {
    if (algorithm !== "sha256") throw new Error("Hashing is only available for SHA-256.");
    return crypto.createHash("sha256").update(text, "utf8").digest("hex");
  }

  if (mode === "encrypt") {
    switch (algorithm) {
      case "caesar":
        return caesarShift(text, shift, false);
      case "aes":
        return encryptAES(text, passphrase);
      case "tripledes":
        return encryptTripleDES(text, passphrase);
      case "base64":
        return Buffer.from(text, "utf8").toString("base64");
      case "rsa":
        return rsaEncrypt(text, rsaKeys.publicKey);
      default:
        throw new Error("Unknown algorithm for encryption.");
    }
  }

  if (mode === "decrypt") {
    switch (algorithm) {
      case "caesar":
        return caesarShift(text, shift, true);
      case "aes":
        return decryptAES(text, passphrase);
      case "tripledes":
        return decryptTripleDES(text, passphrase);
      case "base64": {
        const b = Buffer.from(normalizeBase64(text), "base64");
        if (!b.length && String(text).trim()) {
          throw new Error("Invalid Base64 input.");
        }
        try {
          return b.toString("utf8");
        } catch {
          throw new Error("Could not decode Base64 as UTF-8 text.");
        }
      }
      case "rsa":
        try {
          return rsaDecrypt(text, rsaKeys.privateKey);
        } catch {
          throw new Error("RSA decryption failed — use ciphertext from this session only.");
        }
      default:
        throw new Error("Unknown algorithm for decryption.");
    }
  }

  throw new Error('Mode must be "encrypt", "decrypt", or "hash".');
}

module.exports = {
  processRequest,
  DEFAULT_PASSPHRASE,
};
