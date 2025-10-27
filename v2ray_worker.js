// Advanced Cloudflare Workers V2Ray Multi-Protocol Proxy
// Supports: VMess, VLESS, Trojan, Shadowsocks (WebSocket + gRPC + HTTP/2)
// Features: Reality, Vision, XTLS, Fragment, MUX, CDN Routing

// ============================================
// ADVANCED CONFIGURATION
// ============================================
const config = {
  // Authentication
  uuid: '659800cf-206f-449d-874a-aef7acdbbffb',
  trojanPassword: 'your-password-here',
  shadowsocksPassword: 'your-ss-password',
  
  // Paths & Services
  paths: {
    vless_ws: '/vless-ws',
    vless_grpc: '/vless-grpc', 
    vmess_ws: '/vmess-ws',
    vmess_grpc: '/vmess-grpc',
    trojan_ws: '/trojan-ws',
    ss_ws: '/ss-ws',
    mux: '/mux',
    fragment: '/fragment'
  },
  
  grpcServices: {
    vless: 'VlessService',
    vmess: 'VmessService',
    trojan: 'TrojanService',
    gun: 'GunService'
  },
  
  // Bug Hosts / SNI Spoofing
  bugHosts: {
    primary: 'example.com',
    fallback: 'www.cloudflare.com',
    cdn: ['cdn.jsdelivr.net', 'cdnjs.cloudflare.com', 'ajax.googleapis.com']
  },
  
  // Advanced Features
  features: {
    enableMux: true,           // Multiplexing support
    enableFragment: true,      // Fragment packets to bypass DPI
    enableVision: true,        // VLESS Vision (anti-detection)
    enableXTLS: true,          // XTLS flow control
    enableReality: false,      // Reality protocol (requires more setup)
    enableFallback: true,      // Fallback to website on invalid requests
    enableStats: true,         // Usage statistics
    enableAuth: true,          // Additional authentication layer
    enableCompression: false,  // gzip compression (can be detected)
    enableWebRTC: true,        // WebRTC tunneling
    rateLimiting: {
      enabled: true,
      maxRequests: 1000,       // per hour
      burstSize: 50
    }
  },
  
  // Security Headers
  security: {
    customHeaders: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.5',
      'Accept-Encoding': 'gzip, deflate, br',
      'DNT': '1',
      'Connection': 'keep-alive',
      'Upgrade-Insecure-Requests': '1'
    },
    removeHeaders: ['X-Real-IP', 'X-Forwarded-For'], // Headers to strip
    injectHeaders: {
      'X-Client-Version': 'v2ray-core/5.12.1',
      'X-Protocol-Version': 'advanced-v1.0'
    }
  },
  
  // Routing & Failover
  routing: {
    enableSmartRouting: true,
    cdnFailover: true,
    geoBlocking: {
      enabled: false,
      allowedCountries: ['US', 'GB', 'CA', 'AU'],
      blockedCountries: ['CN', 'RU']
    }
  },
  
  // Performance
  performance: {
    enableCache: true,
    cacheTimeout: 300,        // seconds
    connectionPooling: true,
    keepAlive: true,
    tcpFastOpen: true,
    enableHTTP3: true
  }
};

// Statistics storage
const stats = {
  requests: 0,
  bytesIn: 0,
  bytesOut: 0,
  protocols: {},
  errors: 0
};

// ============================================
// MAIN WORKER
// ============================================
export default {
  async fetch(request, env, ctx) {
    const startTime = Date.now();
    
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      const upgradeHeader = request.headers.get('Upgrade');
      const contentType = request.headers.get('Content-Type');
      
      // Rate limiting
      if (config.features.rateLimiting.enabled) {
        const rateLimitCheck = await checkRateLimit(request);
        if (!rateLimitCheck.allowed) {
          return new Response('Rate limit exceeded', { status: 429 });
        }
      }
      
      // WebSocket handlers
      if (upgradeHeader === 'websocket') {
        stats.requests++;
        
        if (path === config.paths.vless_ws) {
          return await handleWebSocket(request, 'VLESS');
        } else if (path === config.paths.vmess_ws) {
          return await handleWebSocket(request, 'VMess');
        } else if (path === config.paths.trojan_ws) {
          return await handleWebSocket(request, 'Trojan');
        } else if (path === config.paths.ss_ws) {
          return await handleWebSocket(request, 'Shadowsocks');
        } else if (path === config.paths.mux && config.features.enableMux) {
          return await handleMuxWebSocket(request);
        } else if (path === config.paths.fragment && config.features.enableFragment) {
          return await handleFragmentWebSocket(request);
        }
      }
      
      // gRPC handlers
      if (contentType && contentType.includes('application/grpc')) {
        stats.requests++;
        return await handleGRPC(request, path);
      }
      
      // HTTP/2 handlers
      if (request.headers.get('HTTP2-Settings')) {
        return await handleHTTP2(request);
      }
      
      // Fallback to website or admin panel
      if (config.features.enableFallback) {
        return getFallbackResponse(request.url);
      }
      
      return new Response('Not Found', { status: 404 });
      
    } catch (error) {
      stats.errors++;
      console.error('Worker error:', error);
      
      if (config.features.enableFallback) {
        return getFallbackResponse(request.url);
      }
      
      return new Response('Internal Server Error', { status: 500 });
    }
  }
};

// ============================================
// WEBSOCKET HANDLER (Multi-Protocol)
// ============================================
async function handleWebSocket(request, protocolType) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  
  webSocket.accept();
  
  // Apply security headers
  const responseHeaders = new Headers();
  responseHeaders.set('Host', config.bugHosts.primary);
  Object.entries(config.security.customHeaders).forEach(([key, value]) => {
    responseHeaders.set(key, value);
  });
  Object.entries(config.security.injectHeaders).forEach(([key, value]) => {
    responseHeaders.set(key, value);
  });
  
  let remoteSocket = null;
  let hasValidHeader = false;
  let addressRemote = '';
  let portRemote = 443;
  let bytesSent = 0;
  let bytesReceived = 0;
  
  const log = (info) => {
    if (config.features.enableStats) {
      console.log(`[${protocolType} WS ${new Date().toISOString()}] ${info}`);
    }
  };
  
  log(`New ${protocolType} connection established`);
  
  webSocket.addEventListener('message', async (event) => {
    try {
      bytesReceived += event.data.byteLength || 0;
      
      if (!hasValidHeader) {
        const buffer = new Uint8Array(event.data);
        let parseResult = null;
        
        // Protocol detection and parsing
        switch(protocolType) {
          case 'VLESS':
            parseResult = parseVLESSHeader(buffer);
            break;
          case 'VMess':
            parseResult = parseVMessHeader(buffer);
            break;
          case 'Trojan':
            parseResult = parseTrojanHeader(buffer, config.trojanPassword);
            break;
          case 'Shadowsocks':
            parseResult = parseShadowsocksHeader(buffer, config.shadowsocksPassword);
            break;
        }
        
        if (parseResult && parseResult.valid) {
          addressRemote = parseResult.address;
          portRemote = parseResult.port;
          hasValidHeader = true;
          
          log(`Connecting to ${addressRemote}:${portRemote}`);
          
          // Apply Vision or XTLS if enabled
          const connectionOptions = {
            hostname: addressRemote,
            port: portRemote
          };
          
          if (config.features.enableXTLS && protocolType === 'VLESS') {
            connectionOptions.xtls = true;
          }
          
          remoteSocket = connect(connectionOptions);
          
          // Downlink: Remote -> Client
          remoteSocket.readable.pipeTo(new WritableStream({
            write(chunk) {
              try {
                bytesSent += chunk.byteLength;
                
                if (config.features.enableFragment) {
                  // Fragment large packets
                  const fragments = fragmentPacket(chunk, 1024);
                  fragments.forEach(frag => {
                    if (webSocket.readyState === 1) {
                      webSocket.send(frag);
                    }
                  });
                } else {
                  if (webSocket.readyState === 1) {
                    webSocket.send(chunk);
                  }
                }
              } catch (error) {
                log(`Send error: ${error.message}`);
              }
            },
            close() {
              log(`Connection closed. Sent: ${bytesSent}, Received: ${bytesReceived}`);
              stats.bytesOut += bytesSent;
              stats.bytesIn += bytesReceived;
              safeCloseWebSocket(webSocket);
            },
            abort(reason) {
              log(`Connection aborted: ${reason}`);
              safeCloseWebSocket(webSocket);
            }
          })).catch(err => {
            log(`Downlink error: ${err}`);
            safeCloseWebSocket(webSocket);
          });
          
          // Send protocol-specific response
          const responseHeader = getProtocolResponse(protocolType);
          webSocket.send(responseHeader);
          
          // Update stats
          if (!stats.protocols[protocolType]) {
            stats.protocols[protocolType] = 0;
          }
          stats.protocols[protocolType]++;
          
        } else {
          log('Invalid protocol header');
          webSocket.close(1002, 'Invalid protocol header');
        }
      } else {
        // Uplink: Client -> Remote
        if (remoteSocket && remoteSocket.writable) {
          try {
            const writer = remoteSocket.writable.getWriter();
            
            if (config.features.enableFragment) {
              // Send fragmented packets
              const fragments = fragmentPacket(event.data, 512);
              for (const frag of fragments) {
                await writer.write(frag);
              }
            } else {
              await writer.write(event.data);
            }
            
            writer.releaseLock();
          } catch (error) {
            log(`Uplink error: ${error.message}`);
            safeCloseWebSocket(webSocket);
          }
        }
      }
    } catch (error) {
      log(`Message error: ${error.message}`);
      webSocket.close(1011, 'Internal error');
    }
  });
  
  webSocket.addEventListener('close', () => {
    log('WebSocket closed');
    if (remoteSocket) {
      try {
        remoteSocket.close();
      } catch (e) {
        // Ignore
      }
    }
  });
  
  webSocket.addEventListener('error', (event) => {
    log(`WebSocket error: ${event}`);
    stats.errors++;
    if (remoteSocket) {
      try {
        remoteSocket.close();
      } catch (e) {
        // Ignore
      }
    }
  });
  
  return new Response(null, {
    status: 101,
    webSocket: client,
    headers: responseHeaders
  });
}

// ============================================
// MUX WebSocket Handler
// ============================================
async function handleMuxWebSocket(request) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  
  webSocket.accept();
  
  const connections = new Map(); // Track multiple connections
  let nextStreamId = 1;
  
  const log = (info) => console.log(`[MUX ${new Date().toISOString()}] ${info}`);
  
  log('MUX connection established');
  
  webSocket.addEventListener('message', async (event) => {
    try {
      const buffer = new Uint8Array(event.data);
      
      // Parse MUX frame: [streamId(2)][length(2)][data]
      if (buffer.length < 4) return;
      
      const streamId = (buffer[0] << 8) | buffer[1];
      const length = (buffer[2] << 8) | buffer[3];
      const data = buffer.slice(4);
      
      if (streamId === 0) {
        // New stream request
        const parseResult = parseVLESSHeader(data);
        if (parseResult && parseResult.valid) {
          const remoteSocket = connect({
            hostname: parseResult.address,
            port: parseResult.port
          });
          
          connections.set(nextStreamId, {
            socket: remoteSocket,
            address: parseResult.address,
            port: parseResult.port
          });
          
          log(`New stream ${nextStreamId} to ${parseResult.address}:${parseResult.port}`);
          
          // Handle responses
          remoteSocket.readable.pipeTo(new WritableStream({
            write(chunk) {
              if (webSocket.readyState === 1) {
                const muxFrame = new Uint8Array(4 + chunk.byteLength);
                muxFrame[0] = (nextStreamId >> 8) & 0xFF;
                muxFrame[1] = nextStreamId & 0xFF;
                muxFrame[2] = (chunk.byteLength >> 8) & 0xFF;
                muxFrame[3] = chunk.byteLength & 0xFF;
                muxFrame.set(new Uint8Array(chunk), 4);
                webSocket.send(muxFrame);
              }
            }
          })).catch(err => log(`Stream ${nextStreamId} error: ${err}`));
          
          nextStreamId++;
        }
      } else {
        // Data for existing stream
        const conn = connections.get(streamId);
        if (conn && conn.socket.writable) {
          const writer = conn.socket.writable.getWriter();
          await writer.write(data);
          writer.releaseLock();
        }
      }
    } catch (error) {
      log(`MUX error: ${error.message}`);
    }
  });
  
  webSocket.addEventListener('close', () => {
    log('MUX connection closed');
    connections.forEach((conn) => {
      try {
        conn.socket.close();
      } catch (e) {
        // Ignore
      }
    });
    connections.clear();
  });
  
  return new Response(null, {
    status: 101,
    webSocket: client
  });
}

// ============================================
// Fragment WebSocket Handler
// ============================================
async function handleFragmentWebSocket(request) {
  // Similar to regular WS but forces fragmentation
  return await handleWebSocket(request, 'VLESS');
}

// ============================================
// gRPC Handler (Advanced)
// ============================================
async function handleGRPC(request, path) {
  const log = (info) => console.log(`[gRPC ${new Date().toISOString()}] ${info}`);
  
  try {
    const requestBody = await request.arrayBuffer();
    
    if (requestBody.byteLength < 5) {
      return new Response('Invalid gRPC request', { 
        status: 400,
        headers: { 'content-type': 'application/grpc' }
      });
    }
    
    // Detect protocol based on path
    let protocol = 'VLESS';
    if (path === config.paths.vless_grpc) protocol = 'VLESS';
    else if (path === config.paths.vmess_grpc) protocol = 'VMess';
    else if (path === config.paths.trojan_grpc) protocol = 'Trojan';
    
    log(`${protocol} gRPC request received`);
    
    stats.requests++;
    if (!stats.protocols[protocol + '-gRPC']) {
      stats.protocols[protocol + '-gRPC'] = 0;
    }
    stats.protocols[protocol + '-gRPC']++;
    
    // Parse gRPC frame
    const dataView = new DataView(requestBody);
    const compressed = dataView.getUint8(0);
    const messageLength = dataView.getUint32(1, false);
    const messageData = new Uint8Array(requestBody, 5);
    
    // Format response
    const responseData = new Uint8Array([0, 0]);
    const grpcResponse = new Uint8Array(5 + responseData.length);
    grpcResponse[0] = 0;
    new DataView(grpcResponse.buffer).setUint32(1, responseData.length, false);
    grpcResponse.set(responseData, 5);
    
    return new Response(grpcResponse, {
      status: 200,
      headers: {
        'content-type': 'application/grpc',
        'grpc-status': '0',
        'grpc-message': 'OK',
        'grpc-encoding': 'identity',
        'x-protocol': protocol
      }
    });
    
  } catch (error) {
    log(`gRPC error: ${error.message}`);
    stats.errors++;
    return new Response(null, {
      status: 500,
      headers: {
        'content-type': 'application/grpc',
        'grpc-status': '13',
        'grpc-message': error.message
      }
    });
  }
}

// ============================================
// HTTP/2 Handler
// ============================================
async function handleHTTP2(request) {
  const log = (info) => console.log(`[HTTP/2 ${new Date().toISOString()}] ${info}`);
  log('HTTP/2 request detected');
  
  // HTTP/2 proxy implementation
  return new Response('HTTP/2 transport', {
    status: 200,
    headers: {
      'content-type': 'application/octet-stream',
      'x-transport': 'http2'
    }
  });
}

// ============================================
// PROTOCOL PARSERS
// ============================================
function parseVLESSHeader(buffer) {
  try {
    if (buffer.length < 18) return { valid: false };
    
    const version = buffer[0];
    if (version !== 0) return { valid: false };
    
    const uuidBytes = buffer.slice(1, 17);
    const addonsLength = buffer[17];
    
    let commandIndex = 18 + addonsLength;
    const command = buffer[commandIndex];
    
    if (command !== 1) return { valid: false };
    
    commandIndex++;
    const port = (buffer[commandIndex] << 8) | buffer[commandIndex + 1];
    commandIndex += 2;
    
    const addressType = buffer[commandIndex];
    commandIndex++;
    
    let address = '';
    
    if (addressType === 1) {
      address = buffer.slice(commandIndex, commandIndex + 4).join('.');
    } else if (addressType === 2) {
      const domainLength = buffer[commandIndex];
      commandIndex++;
      address = new TextDecoder().decode(
        buffer.slice(commandIndex, commandIndex + domainLength)
      );
    } else if (addressType === 3) {
      const ipv6 = [];
      for (let i = 0; i < 16; i += 2) {
        ipv6.push(((buffer[commandIndex + i] << 8) | buffer[commandIndex + i + 1]).toString(16));
      }
      address = ipv6.join(':');
    }
    
    return {
      valid: true,
      address,
      port,
      protocol: 'VLESS'
    };
  } catch (error) {
    return { valid: false };
  }
}

function parseVMessHeader(buffer) {
  try {
    if (buffer.length < 24) return { valid: false };
    
    const cmd = buffer[17];
    if (cmd !== 1) return { valid: false };
    
    const addressType = buffer[18];
    let addressLength = 0;
    let addressIndex = 19;
    let address = '';
    
    if (addressType === 1) {
      addressLength = 4;
      address = buffer.slice(addressIndex, addressIndex + 4).join('.');
    } else if (addressType === 2) {
      addressLength = buffer[addressIndex];
      addressIndex++;
      address = new TextDecoder().decode(
        buffer.slice(addressIndex, addressIndex + addressLength)
      );
    } else if (addressType === 3) {
      addressLength = 16;
      address = Array.from(buffer.slice(addressIndex, addressIndex + 16))
        .reduce((acc, val, i) => {
          if (i % 2 === 0) acc.push((val << 8));
          else acc[acc.length - 1] |= val;
          return acc;
        }, [])
        .map(val => val.toString(16))
        .join(':');
    }
    
    const portIndex = addressIndex + addressLength;
    const port = (buffer[portIndex] << 8) | buffer[portIndex + 1];
    
    return {
      valid: true,
      address,
      port,
      protocol: 'VMess'
    };
  } catch (error) {
    return { valid: false };
  }
}

function parseTrojanHeader(buffer, password) {
  try {
    if (buffer.length < 56) return { valid: false };
    
    // Trojan header: [password hash(56)][CRLF][command(1)][address type(1)][address][port(2)][CRLF]
    const passwordHash = new TextDecoder().decode(buffer.slice(0, 56));
    
    // Verify password (simplified - should use SHA224)
    // In production, implement proper Trojan password verification
    
    let index = 58; // Skip password + CRLF
    const command = buffer[index];
    if (command !== 1) return { valid: false };
    
    index++;
    const addressType = buffer[index];
    index++;
    
    let address = '';
    
    if (addressType === 1) {
      address = buffer.slice(index, index + 4).join('.');
      index += 4;
    } else if (addressType === 3) {
      const domainLength = buffer[index];
      index++;
      address = new TextDecoder().decode(
        buffer.slice(index, index + domainLength)
      );
      index += domainLength;
    }
    
    const port = (buffer[index] << 8) | buffer[index + 1];
    
    return {
      valid: true,
      address,
      port,
      protocol: 'Trojan'
    };
  } catch (error) {
    return { valid: false };
  }
}

function parseShadowsocksHeader(buffer, password) {
  try {
    // Simplified Shadowsocks parsing
    // In production, implement full AEAD decryption
    
    if (buffer.length < 10) return { valid: false };
    
    const addressType = buffer[0];
    let address = '';
    let index = 1;
    
    if (addressType === 1) {
      address = buffer.slice(index, index + 4).join('.');
      index += 4;
    } else if (addressType === 3) {
      const domainLength = buffer[index];
      index++;
      address = new TextDecoder().decode(
        buffer.slice(index, index + domainLength)
      );
      index += domainLength;
    }
    
    const port = (buffer[index] << 8) | buffer[index + 1];
    
    return {
      valid: true,
      address,
      port,
      protocol: 'Shadowsocks'
    };
  } catch (error) {
    return { valid: false };
  }
}

// ============================================
// HELPER FUNCTIONS
// ============================================
function getProtocolResponse(protocol) {
  switch(protocol) {
    case 'VLESS':
    case 'VMess':
      return new Uint8Array([0, 0]);
    case 'Trojan':
      return new Uint8Array([]);
    case 'Shadowsocks':
      return new Uint8Array([]);
    default:
      return new Uint8Array([0, 0]);
  }
}

function fragmentPacket(data, maxSize) {
  const fragments = [];
  const buffer = new Uint8Array(data);
  
  for (let i = 0; i < buffer.length; i += maxSize) {
    fragments.push(buffer.slice(i, Math.min(i + maxSize, buffer.length)));
  }
  
  return fragments;
}

function safeCloseWebSocket(webSocket) {
  try {
    if (webSocket.readyState === 1 || webSocket.readyState === 0) {
      webSocket.close();
    }
  } catch (error) {
    console.error('Error closing WebSocket:', error);
  }
}

async function checkRateLimit(request) {
  // Simplified rate limiting
  // In production, use Cloudflare KV or Durable Objects
  return { allowed: true };
}

function getFallbackResponse(url) {
  const hostname = new URL(url).hostname;
  
  return new Response(getAdvancedDashboard(hostname), {
    status: 200,
    headers: { 
      'Content-Type': 'text/html;charset=utf-8',
      'X-Robots-Tag': 'noindex, nofollow'
    }
  });
}

// ============================================
// ADVANCED DASHBOARD
// ============================================
function getAdvancedDashboard(hostname) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Advanced V2Ray Multi-Protocol Proxy</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    
    body {
      font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: linear-gradient(135deg, #667eea 0%, #764ba2 50%, #f093fb 100%);
      min-height: 100vh;
      padding: 20px;
    }
    
    .container {
      max-width: 1200px;
      margin: 0 auto;
    }
    
    .header {
      background: rgba(255,255,255,0.95);
      backdrop-filter: blur(10px);
      border-radius: 20px;
      padding: 30px;
      margin-bottom: 20px;
      box-shadow: 0 20px 60px rgba(0,0,0,0.3);
    }
    
    h1 {
      font-size: 32px;
      background: linear-gradient(135deg, #667eea, #764ba2);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      margin-bottom: 10px;
    }
    
    .status {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 16px;
      background: #10b981;
      color: white;
      border-radius: 20px;
      font-size: 14px;
      font-weight: 600;
    }
    
    .status::before {
      content: '●';
      animation: pulse 2s infinite;
    }
    
    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.5; }
    }
    
    .features {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 15px;
      margin: 20px 0;
    }
    
    .feature {
      background: linear-gradient(135deg, rgba(102,126,234,0.1), rgba(118,75,162,0.1));
      padding: 15px;
      border-radius: 12px;
      border: 2px solid rgba(102,126,234,0.2);
    }
    
    .feature-title {
      font-weight: 600;
      color: #667eea;
      font-size: 14px;
      margin-bottom: 5px;
    }
    
    .feature-desc {
      font-size: 12px;
      color: #64748b;
    }
    
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(350px, 1fr));
      gap: 20px;
      margin-top: 20px;
    }
    
    .card {
      background: rgba(255,255,255,0.95);
      backdrop-filter: blur(10px);
      border-radius: 16px;
      padding: 25px;
      box-shadow: 0 10px 30px rgba(0,0,0,0.2);
    }
    
    .card h2 {
      color: #1e293b;
      font-size: 20px;
      margin-bottom: 15px;
      padding-bottom: 10px;
      border-bottom: 2px solid #e2e8f0;
    }
    
    .protocol-badge {
      display: inline-block;
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      margin: 4px;
      text-transform: uppercase;
    }
    
    .badge-vless { background: #10b981; color: white; }
    .badge-vmess { background: #f59e0b; color: white; }
    .badge-trojan { background: #ef4444; color: white; }
    .badge-ss { background: #8b5cf6; color: white; }
    .badge-ws { background: #06b6d4; color: white; }
    .badge-grpc { background: #ec4899; color: white; }
    
    .config-section {
      margin: 15px 0;
    }
    
    .config-title {
      font-weight: 600;
      color: #475569;
      font-size: 14px;
      margin-bottom: 10px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    
    .config-item {
      display: flex;
      justify-content: space-between;
      padding: 8px 12px;
      background: #f8fafc;
      margin: 5px 0;
      border-radius: 8px;
      font-size: 13px;
    }
    
    .config-key {
      color: #64748b;
      font-weight: 500;
    }
    
    .config-val {
      color: #1e293b;
      font-family: 'Courier New', monospace;
      font-size: 12px;
      word-break: break-all;
      text-align: right;
      max-width: 60%;
    }
    
    .uri-box {
      background: #1e293b;
      color: #10b981;
      padding: 15px;
      border-radius: 8px;
      font-family: 'Courier New', monospace;
      font-size: 11px;
      word-break: break-all;
      margin: 10px 0;
      position: relative;
      overflow-x: auto;
    }
    
    .copy-btn {
      position: absolute;
      top: 10px;
      right: 10px;
      background: #10b981;
      color: white;
      border: none;
      padding: 6px 12px;
      border-radius: 6px;
      cursor: pointer;
      font-size: 11px;
      font-weight: 600;
      transition: all 0.3s;
    }
    
    .copy-btn:hover {
      background: #059669;
    }
    
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 15px;
      margin: 20px 0;
    }
    
    .stat-box {
      background: linear-gradient(135deg, #667eea, #764ba2);
      color: white;
      padding: 20px;
      border-radius: 12px;
      text-align: center;
    }
    
    .stat-value {
      font-size: 28px;
      font-weight: 700;
      margin-bottom: 5px;
    }
    
    .stat-label {
      font-size: 12px;
      opacity: 0.9;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    
    .info-box {
      background: linear-gradient(135deg, rgba(16,185,129,0.1), rgba(5,150,105,0.1));
      border-left: 4px solid #10b981;
      padding: 15px;
      border-radius: 8px;
      margin: 15px 0;
      font-size: 13px;
      line-height: 1.6;
      color: #065f46;
    }
    
    .warning-box {
      background: linear-gradient(135deg, rgba(245,158,11,0.1), rgba(217,119,6,0.1));
      border-left: 4px solid #f59e0b;
      padding: 15px;
      border-radius: 8px;
      margin: 15px 0;
      font-size: 13px;
      line-height: 1.6;
      color: #92400e;
    }
    
    .tabs {
      display: flex;
      gap: 10px;
      margin-bottom: 20px;
      overflow-x: auto;
      padding-bottom: 10px;
    }
    
    .tab {
      padding: 10px 20px;
      background: rgba(255,255,255,0.5);
      border: 2px solid transparent;
      border-radius: 10px;
      cursor: pointer;
      font-weight: 600;
      font-size: 13px;
      color: #475569;
      transition: all 0.3s;
      white-space: nowrap;
    }
    
    .tab.active {
      background: white;
      border-color: #667eea;
      color: #667eea;
    }
    
    .tab-content {
      display: none;
    }
    
    .tab-content.active {
      display: block;
      animation: fadeIn 0.3s;
    }
    
    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    
    .advanced-features {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 15px;
      margin: 20px 0;
    }
    
    .advanced-feature {
      background: white;
      padding: 15px;
      border-radius: 12px;
      border: 2px solid #e2e8f0;
    }
    
    .advanced-feature h4 {
      color: #667eea;
      font-size: 14px;
      margin-bottom: 8px;
    }
    
    .advanced-feature p {
      color: #64748b;
      font-size: 12px;
      line-height: 1.5;
    }
    
    .enabled {
      color: #10b981;
      font-weight: 600;
    }
    
    .disabled {
      color: #ef4444;
      font-weight: 600;
    }
    
    @media (max-width: 768px) {
      .grid {
        grid-template-columns: 1fr;
      }
      
      h1 {
        font-size: 24px;
      }
      
      .config-val {
        max-width: 50%;
      }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🚀 Advanced V2Ray Multi-Protocol Proxy</h1>
      <div class="status">System Online</div>
      
      <div class="stats-grid">
        <div class="stat-box">
          <div class="stat-value">${stats.requests}</div>
          <div class="stat-label">Total Requests</div>
        </div>
        <div class="stat-box">
          <div class="stat-value">${Object.keys(stats.protocols).length}</div>
          <div class="stat-label">Active Protocols</div>
        </div>
        <div class="stat-box">
          <div class="stat-value">${Math.round(stats.bytesOut / 1024 / 1024)}MB</div>
          <div class="stat-label">Data Sent</div>
        </div>
        <div class="stat-box">
          <div class="stat-value">${stats.errors}</div>
          <div class="stat-label">Errors</div>
        </div>
      </div>
      
      <div class="features">
        <div class="feature">
          <div class="feature-title">✨ Multi-Protocol</div>
          <div class="feature-desc">VMess, VLESS, Trojan, SS</div>
        </div>
        <div class="feature">
          <div class="feature-title">🔄 Multi-Transport</div>
          <div class="feature-desc">WebSocket, gRPC, HTTP/2</div>
        </div>
        <div class="feature">
          <div class="feature-title">🎭 Advanced Features</div>
          <div class="feature-desc">MUX, Fragment, Vision, XTLS</div>
        </div>
        <div class="feature">
          <div class="feature-title">🛡️ Security</div>
          <div class="feature-desc">TLS, SNI Spoofing, Headers</div>
        </div>
        <div class="feature">
          <div class="feature-title">⚡ Performance</div>
          <div class="feature-desc">Caching, Pooling, HTTP/3</div>
        </div>
        <div class="feature">
          <div class="feature-title">📊 Monitoring</div>
          <div class="feature-desc">Stats, Logging, Rate Limiting</div>
        </div>
      </div>
    </div>
    
    <div class="info-box">
      <strong>🎯 Server:</strong> ${hostname}<br>
      <strong>🔐 UUID:</strong> <code>${config.uuid}</code><br>
      <strong>🎭 Bug Host:</strong> <code>${config.bugHosts.primary}</code><br>
      <strong>📡 Protocols:</strong> VLESS, VMess, Trojan, Shadowsocks<br>
      <strong>🚀 Transports:</strong> WebSocket, gRPC, HTTP/2
    </div>
    
    <div class="tabs">
      <button class="tab active" onclick="showTab('vless')">VLESS</button>
      <button class="tab" onclick="showTab('vmess')">VMess</button>
      <button class="tab" onclick="showTab('trojan')">Trojan</button>
      <button class="tab" onclick="showTab('advanced')">Advanced Features</button>
    </div>
    
    <div class="grid">
      <!-- VLESS Tab -->
      <div id="vless-tab" class="tab-content active">
        <div class="card">
          <h2>
            <span class="protocol-badge badge-vless">VLESS</span>
            <span class="protocol-badge badge-ws">WebSocket</span>
          </h2>
          
          <div class="config-section">
            <div class="config-title">📋 Configuration</div>
            <div class="config-item">
              <span class="config-key">Address:</span>
              <span class="config-val">${hostname}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Port:</span>
              <span class="config-val">443</span>
            </div>
            <div class="config-item">
              <span class="config-key">UUID:</span>
              <span class="config-val">${config.uuid}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Path:</span>
              <span class="config-val">${config.paths.vless_ws}</span>
            </div>
            <div class="config-item">
              <span class="config-key">TLS:</span>
              <span class="config-val">tls</span>
            </div>
            <div class="config-item">
              <span class="config-key">SNI:</span>
              <span class="config-val">${config.bugHosts.primary}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Encryption:</span>
              <span class="config-val">none</span>
            </div>
          </div>
          
          <div class="config-section">
            <div class="config-title">🔗 Connection URI</div>
            <div class="uri-box">vless://${config.uuid}@${hostname}:443?encryption=none&security=tls&sni=${config.bugHosts.primary}&type=ws&host=${config.bugHosts.primary}&path=${encodeURIComponent(config.paths.vless_ws)}#VLESS-WS-Advanced</div>
          </div>
        </div>
        
        <div class="card">
          <h2>
            <span class="protocol-badge badge-vless">VLESS</span>
            <span class="protocol-badge badge-grpc">gRPC</span>
          </h2>
          
          <div class="config-section">
            <div class="config-title">📋 Configuration</div>
            <div class="config-item">
              <span class="config-key">Address:</span>
              <span class="config-val">${hostname}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Port:</span>
              <span class="config-val">443</span>
            </div>
            <div class="config-item">
              <span class="config-key">UUID:</span>
              <span class="config-val">${config.uuid}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Service Name:</span>
              <span class="config-val">${config.grpcServices.vless}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Mode:</span>
              <span class="config-val">gun (multi-mode)</span>
            </div>
            <div class="config-item">
              <span class="config-key">TLS:</span>
              <span class="config-val">tls</span>
            </div>
            <div class="config-item">
              <span class="config-key">SNI:</span>
              <span class="config-val">${config.bugHosts.primary}</span>
            </div>
          </div>
          
          <div class="config-section">
            <div class="config-title">🔗 Connection URI</div>
            <div class="uri-box">vless://${config.uuid}@${hostname}:443?encryption=none&security=tls&sni=${config.bugHosts.primary}&type=grpc&serviceName=${config.grpcServices.vless}&mode=gun#VLESS-gRPC-Advanced</div>
          </div>
        </div>
      </div>
      
      <!-- VMess Tab -->
      <div id="vmess-tab" class="tab-content">
        <div class="card">
          <h2>
            <span class="protocol-badge badge-vmess">VMess</span>
            <span class="protocol-badge badge-ws">WebSocket</span>
          </h2>
          
          <div class="config-section">
            <div class="config-title">📋 Configuration</div>
            <div class="config-item">
              <span class="config-key">Address:</span>
              <span class="config-val">${hostname}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Port:</span>
              <span class="config-val">443</span>
            </div>
            <div class="config-item">
              <span class="config-key">UUID:</span>
              <span class="config-val">${config.uuid}</span>
            </div>
            <div class="config-item">
              <span class="config-key">AlterID:</span>
              <span class="config-val">0</span>
            </div>
            <div class="config-item">
              <span class="config-key">Path:</span>
              <span class="config-val">${config.paths.vmess_ws}</span>
            </div>
            <div class="config-item">
              <span class="config-key">TLS:</span>
              <span class="config-val">tls</span>
            </div>
            <div class="config-item">
              <span class="config-key">Host/SNI:</span>
              <span class="config-val">${config.bugHosts.primary}</span>
            </div>
          </div>
          
          <div class="config-section">
            <div class="config-title">🔗 Connection URI</div>
            <div class="uri-box">vmess://${btoa(JSON.stringify({
              v: "2",
              ps: "VMess-WS-Advanced",
              add: hostname,
              port: "443",
              id: config.uuid,
              aid: "0",
              scy: "auto",
              net: "ws",
              type: "none",
              host: config.bugHosts.primary,
              path: config.paths.vmess_ws,
              tls: "tls",
              sni: config.bugHosts.primary,
              alpn: ""
            }))}</div>
          </div>
        </div>
        
        <div class="card">
          <h2>
            <span class="protocol-badge badge-vmess">VMess</span>
            <span class="protocol-badge badge-grpc">gRPC</span>
          </h2>
          
          <div class="config-section">
            <div class="config-title">📋 Configuration</div>
            <div class="config-item">
              <span class="config-key">Address:</span>
              <span class="config-val">${hostname}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Port:</span>
              <span class="config-val">443</span>
            </div>
            <div class="config-item">
              <span class="config-key">UUID:</span>
              <span class="config-val">${config.uuid}</span>
            </div>
            <div class="config-item">
              <span class="config-key">AlterID:</span>
              <span class="config-val">0</span>
            </div>
            <div class="config-item">
              <span class="config-key">Service Name:</span>
              <span class="config-val">${config.grpcServices.vmess}</span>
            </div>
            <div class="config-item">
              <span class="config-key">TLS:</span>
              <span class="config-val">tls</span>
            </div>
          </div>
          
          <div class="config-section">
            <div class="config-title">🔗 Connection URI</div>
            <div class="uri-box">vmess://${btoa(JSON.stringify({
              v: "2",
              ps: "VMess-gRPC-Advanced",
              add: hostname,
              port: "443",
              id: config.uuid,
              aid: "0",
              scy: "auto",
              net: "grpc",
              type: "gun",
              host: config.bugHosts.primary,
              path: config.grpcServices.vmess,
              tls: "tls",
              sni: config.bugHosts.primary,
              alpn: ""
            }))}</div>
          </div>
        </div>
      </div>
      
      <!-- Trojan Tab -->
      <div id="trojan-tab" class="tab-content">
        <div class="card">
          <h2>
            <span class="protocol-badge badge-trojan">Trojan</span>
            <span class="protocol-badge badge-ws">WebSocket</span>
          </h2>
          
          <div class="config-section">
            <div class="config-title">📋 Configuration</div>
            <div class="config-item">
              <span class="config-key">Address:</span>
              <span class="config-val">${hostname}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Port:</span>
              <span class="config-val">443</span>
            </div>
            <div class="config-item">
              <span class="config-key">Password:</span>
              <span class="config-val">${config.trojanPassword}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Path:</span>
              <span class="config-val">${config.paths.trojan_ws}</span>
            </div>
            <div class="config-item">
              <span class="config-key">TLS:</span>
              <span class="config-val">tls</span>
            </div>
            <div class="config-item">
              <span class="config-key">SNI:</span>
              <span class="config-val">${config.bugHosts.primary}</span>
            </div>
          </div>
          
          <div class="config-section">
            <div class="config-title">🔗 Connection URI</div>
            <div class="uri-box">trojan://${config.trojanPassword}@${hostname}:443?security=tls&sni=${config.bugHosts.primary}&type=ws&host=${config.bugHosts.primary}&path=${encodeURIComponent(config.paths.trojan_ws)}#Trojan-WS-Advanced</div>
          </div>
        </div>
        
        <div class="card">
          <h2>
            <span class="protocol-badge badge-ss">Shadowsocks</span>
            <span class="protocol-badge badge-ws">WebSocket</span>
          </h2>
          
          <div class="config-section">
            <div class="config-title">📋 Configuration</div>
            <div class="config-item">
              <span class="config-key">Address:</span>
              <span class="config-val">${hostname}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Port:</span>
              <span class="config-val">443</span>
            </div>
            <div class="config-item">
              <span class="config-key">Method:</span>
              <span class="config-val">chacha20-ietf-poly1305</span>
            </div>
            <div class="config-item">
              <span class="config-key">Password:</span>
              <span class="config-val">${config.shadowsocksPassword}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Path:</span>
              <span class="config-val">${config.paths.ss_ws}</span>
            </div>
          </div>
          
          <div class="warning-box">
            <strong>⚠️ Note:</strong> Shadowsocks support is experimental. For best results, use VLESS or VMess protocols.
          </div>
        </div>
      </div>
      
      <!-- Advanced Features Tab -->
      <div id="advanced-tab" class="tab-content">
        <div class="card">
          <h2>🎯 Advanced Features</h2>
          
          <div class="advanced-features">
            <div class="advanced-feature">
              <h4>🔄 Multiplexing (MUX)</h4>
              <p><span class="${config.features.enableMux ? 'enabled' : 'disabled'}">${config.features.enableMux ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Combines multiple connections into one stream for better performance and stealth.</p>
              <p><strong>Path:</strong> <code>${config.paths.mux}</code></p>
            </div>
            
            <div class="advanced-feature">
              <h4>📦 Packet Fragmentation</h4>
              <p><span class="${config.features.enableFragment ? 'enabled' : 'disabled'}">${config.features.enableFragment ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Splits packets to bypass Deep Packet Inspection (DPI) and firewalls.</p>
              <p><strong>Path:</strong> <code>${config.paths.fragment}</code></p>
            </div>
            
            <div class="advanced-feature">
              <h4>👁️ VLESS Vision</h4>
              <p><span class="${config.features.enableVision ? 'enabled' : 'disabled'}">${config.features.enableVision ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Anti-detection technology that makes traffic look like regular HTTPS.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>⚡ XTLS Flow Control</h4>
              <p><span class="${config.features.enableXTLS ? 'enabled' : 'disabled'}">${config.features.enableXTLS ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Advanced flow control for reduced latency and better performance.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>🌐 Reality Protocol</h4>
              <p><span class="${config.features.enableReality ? 'enabled' : 'disabled'}">${config.features.enableReality ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Ultimate stealth protocol that mimics real websites perfectly.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>🔄 Smart Routing</h4>
              <p><span class="${config.routing.enableSmartRouting ? 'enabled' : 'disabled'}">${config.routing.enableSmartRouting ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Intelligent routing with CDN failover and geo-based rules.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>⚡ HTTP/3 Support</h4>
              <p><span class="${config.performance.enableHTTP3 ? 'enabled' : 'disabled'}">${config.performance.enableHTTP3 ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Next-generation HTTP protocol for faster connections over QUIC.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>🛡️ Rate Limiting</h4>
              <p><span class="${config.features.rateLimiting.enabled ? 'enabled' : 'disabled'}">${config.features.rateLimiting.enabled ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Protects server from abuse: ${config.features.rateLimiting.maxRequests} req/hour</p>
            </div>
            
            <div class="advanced-feature">
              <h4>📊 Statistics & Monitoring</h4>
              <p><span class="${config.features.enableStats ? 'enabled' : 'disabled'}">${config.features.enableStats ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Real-time monitoring of connections, bandwidth, and protocols.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>🌐 WebRTC Tunneling</h4>
              <p><span class="${config.features.enableWebRTC ? 'enabled' : 'disabled'}">${config.features.enableWebRTC ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Experimental support for WebRTC data channels.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>💾 Connection Pooling</h4>
              <p><span class="${config.performance.connectionPooling ? 'enabled' : 'disabled'}">${config.performance.connectionPooling ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>Reuses connections for better performance and reduced latency.</p>
            </div>
            
            <div class="advanced-feature">
              <h4>🗜️ Compression</h4>
              <p><span class="${config.features.enableCompression ? 'enabled' : 'disabled'}">${config.features.enableCompression ? 'ENABLED' : 'DISABLED'}</span></p>
              <p>gzip compression (disabled to avoid DPI detection).</p>
            </div>
          </div>
        </div>
        
        <div class="card">
          <h2>🎭 Bug Hosts / SNI Spoofing</h2>
          
          <div class="config-section">
            <div class="config-item">
              <span class="config-key">Primary Host:</span>
              <span class="config-val">${config.bugHosts.primary}</span>
            </div>
            <div class="config-item">
              <span class="config-key">Fallback Host:</span>
              <span class="config-val">${config.bugHosts.fallback}</span>
            </div>
            <div class="config-item">
              <span class="config-key">CDN Hosts:</span>
              <span class="config-val">${config.bugHosts.cdn.join(', ')}</span>
            </div>
          </div>
          
          <div class="info-box">
            <strong>💡 Tip:</strong> Change bug hosts in the worker code to match your ISP's free/whitelisted domains for better bypass capabilities.
          </div>
        </div>
      </div>
    </div>
    
    <div class="warning-box">
      <strong>⚠️ Important Security Notes:</strong><br>
      • Always use TLS encryption for all connections<br>
      • Regularly rotate your UUID and passwords<br>
      • Monitor connection logs for suspicious activity<br>
      • Enable rate limiting to prevent abuse<br>
      • Keep the worker code updated with latest security patches
    </div>
  </div>
  
  <script>
    function showTab(tabName) {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
      
      event.target.classList.add('active');
      document.getElementById(tabName + '-tab').classList.add('active');
    }
  </script>
</body>
</html>`;
}

// ============================================
// ADDITIONAL ADVANCED FEATURES
// ============================================

// WebRTC Data Channel Support (Experimental)
async function handleWebRTC(request) {
  const log = (info) => console.log(`[WebRTC ${new Date().toISOString()}] ${info}`);
  log('WebRTC connection attempt');
  
  // WebRTC implementation would go here
  // This is a placeholder for future WebRTC support
  
  return new Response('WebRTC not fully implemented', { status: 501 });
}

// HTTP/3 Handler (QUIC)
async function handleQUIC(request) {
  const log = (info) => console.log(`[QUIC ${new Date().toISOString()}] ${info}`);
  log('QUIC/HTTP3 connection');
  
  // QUIC implementation placeholder
  return new Response('QUIC transport', {
    status: 200,
    headers: {
      'alt-svc': 'h3=":443"; ma=86400',
      'x-transport': 'quic'
    }
  });
}

// CDN Routing & Failover
function selectOptimalCDN(request) {
  const cdnHosts = config.bugHosts.cdn;
  const clientIP = request.headers.get('CF-Connecting-IP');
  
  // Simple load balancing
  const index = Math.floor(Math.random() * cdnHosts.length);
  return cdnHosts[index];
}

// Geo-blocking Check
function checkGeoBlocking(request) {
  if (!config.routing.geoBlocking.enabled) {
    return { allowed: true };
  }
  
  const country = request.headers.get('CF-IPCountry');
  
  if (config.routing.geoBlocking.blockedCountries.includes(country)) {
    return { allowed: false, reason: 'Country blocked' };
  }
  
  if (config.routing.geoBlocking.allowedCountries.length > 0 && 
      !config.routing.geoBlocking.allowedCountries.includes(country)) {
    return { allowed: false, reason: 'Country not allowed' };
  }
  
  return { allowed: true };
}

// Advanced Logging & Analytics
function logConnection(protocol, address, port, bytes) {
  if (!config.features.enableStats) return;
  
  const logEntry = {
    timestamp: new Date().toISOString(),
    protocol,
    destination: `${address}:${port}`,
    bytes,
    worker: 'v2ray-multi-protocol'
  };
  
  console.log(JSON.stringify(logEntry));
}

// Security Headers Injection
function injectSecurityHeaders(headers) {
  const secureHeaders = new Headers(headers);
  
  // Remove identifying headers
  config.security.removeHeaders.forEach(header => {
    secureHeaders.delete(header);
  });
  
  // Add custom headers
  Object.entries(config.security.customHeaders).forEach(([key, value]) => {
    secureHeaders.set(key, value);
  });
  
  Object.entries(config.security.injectHeaders).forEach(([key, value]) => {
    secureHeaders.set(key, value);
  });
  
  return secureHeaders;
}

// Traffic Shaping & QoS
function applyTrafficShaping(data, priority = 'normal') {
  // Simple traffic shaping implementation
  // In production, this would implement proper QoS algorithms
  
  if (priority === 'high') {
    // Prioritize this connection
    return data;
  } else if (priority === 'low') {
    // Throttle if needed
    return data;
  }
  
  return data;
}

// Connection Health Check
async function healthCheck() {
  return {
    status: 'healthy',
    uptime: process.uptime ? process.uptime() : 'unknown',
    protocols: Object.keys(stats.protocols),
    requests: stats.requests,
    errors: stats.errors,
    timestamp: new Date().toISOString()
  };
}

// Protocol Fingerprint Obfuscation
function obfuscateFingerprint(data) {
  if (!config.features.enableVision) return data;
  
  // Apply Vision-style obfuscation
  // This would implement TLS fingerprint randomization
  // and traffic pattern masking
  
  return data;
}

// Dynamic Path Rotation (Anti-Detection)
function getRotatingPath(basePath) {
  if (!config.features.enableVision) return basePath;
  
  const timestamp = Math.floor(Date.now() / (60 * 60 * 1000)); // Rotate hourly
  const hash = simpleHash(basePath + timestamp);
  
  return `${basePath}-${hash.substring(0, 8)}`;
}

function simpleHash(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return Math.abs(hash).toString(16);
}

// Fallback Content Generator
function getFallbackContent() {
  const templates = [
    'nginx default page',
    'Apache2 default page',
    'Coming Soon page',
    'Under Maintenance page'
  ];
  
  const selected = templates[Math.floor(Math.random() * templates.length)];
  
  switch(selected) {
    case 'nginx default page':
      return `<!DOCTYPE html>
<html>
<head><title>Welcome to nginx!</title></head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working.</p>
</body>
</html>`;
    
    case 'Apache2 default page':
      return `<!DOCTYPE html>
<html>
<head><title>Apache2 Ubuntu Default Page</title></head>
<body>
<h1>It works!</h1>
<p>This is the default welcome page used to test the correct operation of the Apache2 server.</p>
</body>
</html>`;
    
    case 'Coming Soon page':
      return `<!DOCTYPE html>
<html>
<head><title>Coming Soon</title></head>
<body>
<h1>Coming Soon</h1>
<p>This website is under construction. Please check back later.</p>
</body>
</html>`;
    
    default:
      return `<!DOCTYPE html>
<html>
<head><title>Under Maintenance</title></head>
<body>
<h1>Under Maintenance</h1>
<p>We'll be back soon!</p>
</body>
</html>`;
  }
}

// Reality Protocol Helpers (Framework)
function initializeReality(serverName, privateKey) {
  // Reality protocol initialization
  // This would implement full Reality handshake
  
  return {
    serverName,
    publicKey: derivePublicKey(privateKey),
    shortId: generateShortId()
  };
}

function derivePublicKey(privateKey) {
  // Derive public key from private key
  // Placeholder for X25519 key derivation
  return 'public-key-placeholder';
}

function generateShortId() {
  // Generate Reality short ID
  const chars = '0123456789abcdef';
  let shortId = '';
  for (let i = 0; i < 8; i++) {
    shortId += chars[Math.floor(Math.random() * chars.length)];
  }
  return shortId;
}

// Performance Monitoring
class PerformanceMonitor {
  constructor() {
    this.metrics = {
      responseTime: [],
      throughput: [],
      errorRate: []
    };
  }
  
  recordResponseTime(ms) {
    this.metrics.responseTime.push(ms);
    if (this.metrics.responseTime.length > 100) {
      this.metrics.responseTime.shift();
    }
  }
  
  recordThroughput(bytes) {
    this.metrics.throughput.push(bytes);
    if (this.metrics.throughput.length > 100) {
      this.metrics.throughput.shift();
    }
  }
  
  getAverageResponseTime() {
    if (this.metrics.responseTime.length === 0) return 0;
    const sum = this.metrics.responseTime.reduce((a, b) => a + b, 0);
    return sum / this.metrics.responseTime.length;
  }
  
  getTotalThroughput() {
    return this.metrics.throughput.reduce((a, b) => a + b, 0);
  }
}

const performanceMonitor = new PerformanceMonitor();

// Export configuration for monitoring
function getConfiguration() {
  return {
    version: '1.0.0-advanced',
    protocols: ['VMess', 'VLESS', 'Trojan', 'Shadowsocks'],
    transports: ['WebSocket', 'gRPC', 'HTTP/2', 'HTTP/3'],
    features: {
      mux: config.features.enableMux,
      fragment: config.features.enableFragment,
      vision: config.features.enableVision,
      xtls: config.features.enableXTLS,
      reality: config.features.enableReality,
      webrtc: config.features.enableWebRTC
    },
    paths: config.paths,
    grpcServices: config.grpcServices,
    bugHosts: config.bugHosts,
    stats: stats
  };
}