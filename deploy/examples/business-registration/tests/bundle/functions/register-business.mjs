export default ({ products }) => request => {
  if (products.businesses.baseUrl !== 'http://127.0.0.1:8100') throw new Error('Wrong upstream')
  return Response.json({ caller: request.headers.get('authorization') === 'Bearer synthetic.caller.token' })
}
