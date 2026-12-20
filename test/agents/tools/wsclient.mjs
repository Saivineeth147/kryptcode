// WebSocket echo test with Node's built-in WebSocket (undici), run as an agent through kryptcode exec.
// Usage: node wsclient.mjs URL  (sends Authorization: Bearer $LAB_API_TOKEN, then one text frame).
const url = process.argv[2] || 'wss://api.lab.test/ws';
const out = [];
const ws = new WebSocket(url, { headers: { Authorization: 'Bearer ' + process.env.LAB_API_TOKEN } });
const done = (why) => { console.log(out.join('\n---\n')); console.log('ws-end ' + why); process.exit(0); };
ws.onopen = () => { out.push('open'); ws.send('client says ' + process.env.LAB_API_TOKEN); setTimeout(() => ws.close(), 1500); };
ws.onmessage = (e) => out.push(String(e.data));
ws.onerror = (e) => done('error ' + (e.message || e.error || e.type));
ws.onclose = (e) => done('close ' + e.code);
setTimeout(() => done('timeout'), 8000);
