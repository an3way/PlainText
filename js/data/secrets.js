// Finds the parts of readable data that stay hidden until someone presses "Show".
// Text is returned as a list of normal strings and { secret } parts.
import { isPasswordField } from '../detect/passwords.js';

const SECRET_NAME = /token|secret|session|sess?id|api[-_]?key|auth|csrf|xsrf|jwt|otp|^pin$|^code$/i;
export const isSecretName = name => isPasswordField(name) || SECRET_NAME.test(name);

const SECRET_HEADERS = ['authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-auth-token'];
export const isSecretHeader = name => SECRET_HEADERS.includes(name.toLowerCase()) || SECRET_NAME.test(name);

// What stands in front of the secret goes into the first group, the secret into the second.
const PATTERNS = [
  /^((?:proxy-)?authorization:[ \t]*|(?:set-)?cookie:[ \t]*|x-api-key:[ \t]*|x-auth-token:[ \t]*)([^\r\n]+)/gim,
  /^(PASS[ \t]+)([^\r\n]+)/gim,
  /(?<![\w%.[\]-])([\w%.[\]-]{1,60}=)([^&\s"'<>;]{1,4000})/g, // form fields, checked by name below
  /("(?:[^"\\]{1,60})"\s*:\s*")((?:[^"\\]|\\.){1,4000})(?=")/g, // JSON fields, too
];

const fieldName = before => {
  const name = before.replace(/=$|"\s*:\s*"$|^"/g, '').replace(/^"/, '');
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
};

export function hideSecrets(text) {
  const hidden = [];
  PATTERNS.forEach((pattern, i) => {
    for (const match of text.matchAll(pattern)) {
      if (i >= 2 && !isSecretName(fieldName(match[1]))) continue;
      const start = match.index + match[1].length;
      hidden.push([start, start + match[2].length]);
    }
  });
  hidden.sort((a, b) => a[0] - b[0]);
  const parts = [];
  let at = 0;
  for (const [start, end] of hidden) {
    if (end <= at) continue;
    const from = Math.max(at, start);
    if (from > at) parts.push(text.slice(at, from));
    parts.push({ secret: text.slice(from, end) });
    at = end;
  }
  if (at < text.length) parts.push(text.slice(at));
  return parts;
}
