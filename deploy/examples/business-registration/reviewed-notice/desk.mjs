// The staff desk page Session signs a reviewer or administrator into. It
// serves one fixed page on the private namespace's loopback and holds no
// token; the staff application replaces it.
import { createServer } from 'node:http'

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Review desk</title></head>
<body><main><h1>Review desk</h1><p>You are signed in.</p></main></body></html>
`
const desk = (request, response) => {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    response.writeHead(405, { Allow: 'GET, HEAD' }).end()
    return
  }
  response.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'",
  })
  response.end(request.method === 'HEAD' ? undefined : page)
}
// The review page and the administration page are separate gateway clusters.
for (const port of [8200, 8501]) createServer(desk).listen(port, '127.0.0.1')
