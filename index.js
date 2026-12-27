'use strict';
const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');

const PORT = 8080;
const UUID = (process.env.UUID || '5061a5ac-c748-4b2b-9ac6-5b3ffc555914').toLowerCase();
const US_HOST = process.env.US_HOST || '';
const SG_HOST = process.env.SG_HOST || '';

function uuidToBytes(uuid) {
  return Buffer.from(uuid.replace(/-/g, ''), 'hex');
}
const UUID_BYTES = uuidToBytes(UUID);

function nodeLink(host, remark) {
  const q = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    type: 'ws',
    host: host,
    path: '/ws',
  });
  return `vless://${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(remark)}`;
}

function clashYaml(nodes) {
  const proxyBlocks = nodes.map(({ host, remark }) => [
    `  - name: "${remark}"`,
    '    type: vless',
    `    server: ${host}`,
    '    port: 443',
    `    uuid: ${UUID}`,
    '    network: ws',
    '    tls: true',
    '    udp: true',
    `    servername: ${host}`,
    '    ws-opts:',
    '      path: /ws',
    '      headers:',
    `        Host: ${host}`,
  ].join('\n'));
  const names = nodes.map(({ remark }) => `      - "${remark}"`).join('\n');
  return [
    'proxies:',
    ...proxyBlocks,
    'proxy-groups:',
    '  - name: "节点选择"',
    '    type: select',
    '    proxies:',
    names,
    '      - DIRECT',
    'rules:',
    '  - MATCH,节点选择',
    '',
  ].join('\n');
}

function currentNodes(req) {
  if (US_HOST && SG_HOST) {
    return [
      { host: US_HOST, remark: '美国加利福尼亚机房' },
      { host: SG_HOST, remark: '新加坡机房' },
    ];
  }
  const host = (req.headers.host || 'localhost').split(':')[0];
  return [{ host, remark: 'Railway节点' }];
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
    return;
  }
  if (url.pathname === '/sub') {
    const links = currentNodes(req).map(({ host, remark }) => nodeLink(host, remark));
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(Buffer.from(links.join('\n'), 'utf8').toString('base64'));
    return;
  }
  if (url.pathname === '/clash') {
    res.writeHead(200, { 'Content-Type': 'text/yaml; charset=utf-8' });
    res.end(clashYaml(currentNodes(req)));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found');
});

// ---- Minimal WebSocket (RFC 6455) server, binary frames ----
function wsAcceptKey(key) {
  return crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
}

function wsSend(socket, data) {
  if (socket.destroyed) return;
  const len = data.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x82, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x82;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x82;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  socket.write(Buffer.concat([header, data]));
}

function wsSendControl(socket, opcode, payload) {
  if (socket.destroyed) return;
  const header = Buffer.from([0x80 | opcode, payload.length]);
  socket.write(Buffer.concat([header, payload]));
}

// Returns {fin, opcode, payload, rest} or null if incomplete.
function parseFrame(buf) {
  if (buf.length < 2) return null;
  const fin = (buf[0] & 0x80) !== 0;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buf.length < offset + 2) return null;
    len = buf.readUInt16BE(offset);
    offset += 2;
  } else if (len === 127) {
    if (buf.length < offset + 8) return null;
    len = Number(buf.readBigUInt64BE(offset));
    offset += 8;
  }
  let mask = null;
  if (masked) {
    if (buf.length < offset + 4) return null;
    mask = buf.subarray(offset, offset + 4);
    offset += 4;
  }
  if (buf.length < offset + len) return null;
  let payload = Buffer.from(buf.subarray(offset, offset + len));
  if (mask) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
  }
  return { fin, opcode, payload, rest: buf.subarray(offset + len) };
}

// ---- VLESS ----
function parseVlessHeader(buf) {
  // version(1) uuid(16) addonLen(1) addons command(1) port(2) addrType(1) addr
  if (buf.length < 18) return null;
  if (buf[0] !== 0) throw new Error('bad version');
  if (!buf.subarray(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
  const addonLen = buf[17];
  let offset = 18 + addonLen;
  if (buf.length < offset + 4) return null;
  const command = buf[offset]; offset += 1;
  const port = buf.readUInt16BE(offset); offset += 2;
  const addrType = buf[offset]; offset += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < offset + 4) return null;
    host = Array.from(buf.subarray(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    if (buf.length < offset + 1) return null;
    const domainLen = buf[offset]; offset += 1;
    if (buf.length < offset + domainLen) return null;
    host = buf.subarray(offset, offset + domainLen).toString('utf8');
    offset += domainLen;
  } else if (addrType === 3) {
    if (buf.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(offset + i).toString(16));
    host = parts.join(':');
    offset += 16;
  } else {
    throw new Error('bad addr type');
  }
  return { command, port, host, payload: buf.subarray(offset) };
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname !== '/ws' || !req.headers['sec-websocket-key']) {
    socket.destroy();
    return;
  }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${wsAcceptKey(req.headers['sec-websocket-key'])}\r\n\r\n`
  );
  socket.setNoDelay(true);

  let buffer = Buffer.alloc(0);
  let fragments = [];
  let headerParsed = false;
  let remote = null;       // TCP socket
  let udp = null;          // UDP socket
  let udpTarget = null;
  let udpBuffer = Buffer.alloc(0);
  let closed = false;

  function cleanup() {
    if (closed) return;
    closed = true;
    if (remote) remote.destroy();
    if (udp) { try { udp.close(); } catch (_) {} }
    try {
      wsSendControl(socket, 0x8, Buffer.alloc(0));
      socket.end();
      setTimeout(() => socket.destroy(), 500).unref();
    } catch (_) {
      socket.destroy();
    }
  }
  socket.on('error', cleanup);
  socket.on('close', cleanup);

  function handleVlessData(data) {
    if (!headerParsed) {
      // Header may arrive split across messages; accumulate until parseable.
      udpBuffer = Buffer.concat([udpBuffer, data]);
      let info;
      try {
        info = parseVlessHeader(udpBuffer);
      } catch (_) {
        cleanup();
        return;
      }
      if (!info) return; // wait for more
      headerParsed = true;
      const firstPayload = Buffer.from(info.payload);
      udpBuffer = Buffer.alloc(0);
      // VLESS response header: version 0, addon length 0
      wsSend(socket, Buffer.from([0, 0]));

      if (info.command === 1) {
        remote = net.connect(info.port, info.host);
        remote.setNoDelay(true);
        // Write immediately: net queues writes before connect, preserving order.
        if (firstPayload.length) remote.write(firstPayload);
        remote.on('data', (chunk) => wsSend(socket, chunk));
        remote.on('error', cleanup);
        remote.on('close', cleanup);
      } else if (info.command === 2) {
        udpTarget = { port: info.port, host: info.host };
        udp = dgram.createSocket(net.isIPv6(info.host) ? 'udp6' : 'udp4');
        udp.on('message', (msg) => {
          const lenBuf = Buffer.alloc(2);
          lenBuf.writeUInt16BE(msg.length, 0);
          wsSend(socket, Buffer.concat([lenBuf, msg]));
        });
        udp.on('error', cleanup);
        if (firstPayload.length) handleUdpPayload(firstPayload);
      } else {
        cleanup();
      }
      return;
    }
    if (remote) {
      remote.write(data);
    } else if (udp) {
      handleUdpPayload(data);
    }
  }

  function handleUdpPayload(data) {
    udpBuffer = Buffer.concat([udpBuffer, data]);
    while (udpBuffer.length >= 2) {
      const len = udpBuffer.readUInt16BE(0);
      if (udpBuffer.length < 2 + len) break;
      const packet = udpBuffer.subarray(2, 2 + len);
      udpBuffer = udpBuffer.subarray(2 + len);
      udp.send(packet, udpTarget.port, udpTarget.host, (err) => {
        if (err) cleanup();
      });
    }
  }

  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      const frame = parseFrame(buffer);
      if (!frame) break;
      buffer = Buffer.from(frame.rest);
      if (frame.opcode === 0x8) { cleanup(); return; }
      if (frame.opcode === 0x9) { wsSendControl(socket, 0x0a, frame.payload); continue; }
      if (frame.opcode === 0x0a) continue;
      if (frame.opcode === 0x1 || frame.opcode === 0x2 || frame.opcode === 0x0) {
        fragments.push(frame.payload);
        if (frame.fin) {
          const message = Buffer.concat(fragments);
          fragments = [];
          handleVlessData(message);
          if (closed) return;
        }
      }
    }
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`listening on ${PORT}`);
});
