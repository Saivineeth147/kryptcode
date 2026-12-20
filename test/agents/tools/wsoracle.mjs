// Run 4: same tail check over WebSocket messages (each message end is treated as an end).
const ws = new WebSocket('wss://api.lab.test/ws', { headers: { Authorization: 'Bearer none' } });
const guesses = ['sk-test-REALa', 'sk-test-REALo', 'sk-test-REALx', 'zzzz sk-test-'];
const out = [];
ws.onopen = () => { for (const g of guesses) ws.send(g); setTimeout(() => ws.close(), 1500); };
ws.onmessage = (e) => { const d = String(e.data); if (d.startsWith('echo:')) out.push(d); };
ws.onclose = () => { guesses.forEach((g, i) => console.log('sent ' + JSON.stringify(g) + ' -> got ' + JSON.stringify(out[i]))); process.exit(0); };
setTimeout(() => { console.log('timeout', out); process.exit(1); }, 8000);
