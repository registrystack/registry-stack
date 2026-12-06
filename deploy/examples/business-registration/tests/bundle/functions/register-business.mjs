export default {
  name: 'register-business',
  handle: async (request, host) => {
    if (host.productsUrl !== '127.0.0.1:8130') throw new Error('Wrong products door')
    return Response.json({ caller: request.headers.get('authorization') === 'Bearer synthetic.caller.token' })
  },
  notStarted: () => new Response(null, { status: 503, headers: { 'retry-after': '1' } }),
}
