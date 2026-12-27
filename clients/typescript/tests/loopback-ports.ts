import { randomInt } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:net'

const handedOut = new Set<number>()

/**
 * Holds a free loopback port for a process that needs its number before it
 * binds it. Listeners that ask for any port, and outgoing connections, get
 * theirs from the kernel's ephemeral range, which starts at 32768 on Linux and
 * higher on macOS. A port below it stays free after its release, unless a
 * process names that port. This process never gets one number twice.
 */
export async function reserveLoopbackPort(): Promise<{ port: number, release(): Promise<void> }> {
  for (;;) {
    const port = randomInt(24_000, 32_768)
    if (handedOut.has(port)) continue
    const server = createServer()
    try {
      await once(server.listen(port, '127.0.0.1'), 'listening')
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EADDRINUSE') throw error
      continue
    }
    handedOut.add(port)
    return { port, release: () => new Promise(resolve => { server.close(() => resolve()) }) }
  }
}

/** A loopback port that nothing listens on. A connection to it is refused. */
export async function unusedLoopbackPort(): Promise<number> {
  const { port, release } = await reserveLoopbackPort()
  await release()
  return port
}
