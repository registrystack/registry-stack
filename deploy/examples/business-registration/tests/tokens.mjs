// Whether text holds a token value: a JWT or a bearer credential. It never
// returns or reports the value.
const jwt = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/
const bearer = /Bearer\s+[A-Za-z0-9._~+\/-]{16,}/
export const holdsToken = text => jwt.test(text) || bearer.test(text)
