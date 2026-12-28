// SSDP: TVs, speakers and routers announce themselves with short texts that look like HTTP.

const MAX_SIZE = 2048;

// Returns { announces, server } or null. server is what the device says about its software.
export function readSsdp(data) {
  const text = String.fromCharCode(...data.subarray(0, MAX_SIZE));
  if (!/^(NOTIFY \*|M-SEARCH \*|HTTP\/1\.[01] 200)/.test(text)) return null;
  const announces = !text.startsWith('M-SEARCH'); // a search is a question, not an announcement
  const server = /\r\nserver:[ \t]*([^\r\n]+)/i.exec(text);
  return { announces, server: announces && server ? server[1].trim() : null };
}
