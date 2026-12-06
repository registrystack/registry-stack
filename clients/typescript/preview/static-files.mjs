// SPDX-License-Identifier: Apache-2.0
import { extname } from 'node:path'
import staticTypes from './static-types.json' with { type: 'json' }

export const staticPathSegment = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u
const contentTypes = new Map(Object.entries(staticTypes))

export function staticContentType(path) {
  return contentTypes.get(extname(path))
}
