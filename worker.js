import source from './script.lua';

const BLOCK = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access Denied</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#000;color:#fff;font-family:monospace;text-align:center}div{border:1px solid #fff;padding:32px}</style>
<div><h1>ACCESS DENIED</h1><p>Hanya untuk executor.</p></div>`;

const EXECUTOR = /roblox|delta|codex|fluxus|arceus|hydrogen|krnl|wave/i;
const GUARD = 'if not (game and getgenv) then return end\n';

export default {
  async fetch(request) {
    const ua = request.headers.get('User-Agent') || '';
    const browser = (request.headers.get('Accept') || '').includes('text/html');
    const headers = { 'Cache-Control': 'no-store' };

    if (browser || !EXECUTOR.test(ua)) {
      console.log('Diblokir, User-Agent: ' + ua);
      return new Response(BLOCK, { status: 403, headers: { ...headers, 'Content-Type': 'text/html; charset=utf-8' } });
    }
    return new Response(GUARD + source, { headers: { ...headers, 'Content-Type': 'text/plain; charset=utf-8' } });
  }
};
