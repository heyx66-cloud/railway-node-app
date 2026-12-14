const http = require('http');
const net = require('net');
const crypto = require('crypto');
const UUID = process.env.UUID || 'd27ef591-0014-4344-a23d-1a13189d92cc';
const PORT = process.env.PORT || 8080;
const NODES = (process.env.NODES || '').split(';').filter(Boolean).map(s => {
  const [host, name] = s.split('|');
  return { host: host.trim(), name: (name || host).trim() };
});
function subBody() {
  const links = NODES.map(n =>
    `vless://${UUID}@${n.host}:443?encryption=none&security=tls&sni=${n.host}&type=ws&host=${n.host}&path=%2Fws#${encodeURIComponent(n.name)}`
  ).join('\n');
  return Buffer.from(links).toString('base64');
}
const server = http.createServer((req, res) => {
  if (req.url === '/') { res.writeHead(200, {'Content-Type':'text/plain'}); res.end('ok'); }
  else if (req.url === '/sub') { res.writeHead(200, {'Content-Type':'text/plain'}); res.end(subBody()); }
  else { res.writeHead(404); res.end('not found'); }
});
server.on('upgrade', (req, socket) => {
  if (!req.url.startsWith('/ws')) { socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  let buf = Buffer.alloc(0);
  let remote = null;
  let headerDone = false;
  function sendFrame(data) {
    const len = data.length;
    let head;
    if (len < 126) { head = Buffer.from([0x82, len]); }
    else if (len < 65536) { head = Buffer.alloc(4); head[0]=0x82; head[1]=126; head.writeUInt16BE(len,2); }
    else { head = Buffer.alloc(10); head[0]=0x82; head[1]=127; head.writeBigUInt64BE(BigInt(len),2); }
    socket.write(Buffer.concat([head, data]));
  }
  function handlePayload(data) {
    if (!headerDone) {
      if (data.length < 24) { socket.destroy(); return; }
      const uuid = [...data.slice(1,17)].map(b=>b.toString(16).padStart(2,'0')).join('');
      const expect = UUID.replace(/-/g,'');
      if (uuid !== expect) { socket.destroy(); return; }
      let off = 17;
      const addonLen = data[off]; off += 1 + addonLen;
      const cmd = data[off]; off += 1;
      if (cmd !== 1) { socket.destroy(); return; }
      const port = data.readUInt16BE(off); off += 2;
      const atyp = data[off]; off += 1;
      let host;
      if (atyp === 1) { host = [...data.slice(off,off+4)].join('.'); off += 4; }
      else if (atyp === 2) { const l = data[off]; host = data.slice(off+1,off+1+l).toString(); off += 1 + l; }
      else if (atyp === 3) { const parts=[]; for(let i=0;i<8;i++) parts.push(data.readUInt16BE(off+i*2).toString(16)); host = parts.join(':'); off += 16; }
      else { socket.destroy(); return; }
      headerDone = true;
      sendFrame(Buffer.from([0, 0]));
      remote = net.connect(port, host, () => {
        const rest = data.slice(off);
        if (rest.length) remote.write(rest);
      });
      remote.on('data', d => sendFrame(d));
      remote.on('error', () => socket.destroy());
      remote.on('close', () => socket.end());
    } else if (remote) {
      remote.write(data);
    }
  }
  socket.on('data', chunk => {
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) return;
      const opcode = buf[0] & 0x0f;
      const masked = buf[1] & 0x80;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      let mask;
      if (masked) { if (buf.length < off + 4) return; mask = buf.slice(off, off+4); off += 4; }
      if (buf.length < off + len) return;
      let payload = buf.slice(off, off + len);
      if (masked) { payload = Buffer.from(payload); for (let i=0;i<payload.length;i++) payload[i] ^= mask[i%4]; }
      buf = buf.slice(off + len);
      if (opcode === 8) { socket.end(); return; }
      if (opcode === 9) {
        const head = Buffer.from([0x8a, payload.length]);
        socket.write(Buffer.concat([head, payload]));
        continue;
      }
      if (opcode === 1 || opcode === 2 || opcode === 0) handlePayload(payload);
    }
  });
  socket.on('error', () => { if (remote) remote.destroy(); });
  socket.on('close', () => { if (remote) remote.destroy(); });
});
server.listen(PORT, () => console.log('listening on ' + PORT));
