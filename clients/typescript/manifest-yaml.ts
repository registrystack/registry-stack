export interface YamlManifestHeader {
  apiVersion?: string
  kind?: string
}

/**
 * Parse top-level `apiVersion` and `kind` string fields from a single-document
 * YAML 1.2 manifest mapping without adding a runtime dependency to the package.
 * Refuses multi-document streams, duplicate top-level keys, non-mapping roots,
 * and YAML anchors, aliases, or tags on the manifest envelope.
 */
export function parseYamlManifestHeader(source: string): YamlManifestHeader | undefined {
  const text = (source.startsWith('\uFEFF') ? source.slice(1) : source).replace(/\r\n?/gu, '\n')
  const len = text.length
  let pos = 0

  const isInlineWs = (ch: string | undefined) => ch === ' ' || ch === '\t'
  const isBreakOrEnd = (i: number) => i >= len || text[i] === '\n'
  const isFlowDelimiter = (ch: string | undefined) =>
    ch === ',' || ch === '[' || ch === ']' || ch === '{' || ch === '}'
  const isBlockIndicatorEnd = (i: number) => isBreakOrEnd(i) || isInlineWs(text[i])
  const isNodeProperty = (ch: string | undefined) => ch === '&' || ch === '*' || ch === '!'
  const atMarker = (marker: '---' | '...') =>
    (pos === 0 || text[pos - 1] === '\n') && text.startsWith(marker, pos) && isBlockIndicatorEnd(pos + 3)

  const skipInlineWs = () => { while (pos < len && isInlineWs(text[pos])) pos += 1 }
  const skipLineRemainder = () => {
    while (pos < len && text[pos] !== '\n') pos += 1
    if (pos < len) pos += 1
  }
  const consumeLineEndOrComment = (): boolean => {
    skipInlineWs()
    if (pos < len && text[pos] === '#') {
      while (pos < len && text[pos] !== '\n') pos += 1
    }
    if (pos < len && text[pos] !== '\n') return false
    if (pos < len) pos += 1
    return true
  }
  const skipBlankAndComments = () => {
    while (pos < len) {
      const start = pos
      skipInlineWs()
      if (pos < len && text[pos] === '#') {
        skipLineRemainder()
        continue
      }
      if (pos < len && text[pos] === '\n') {
        pos += 1
        continue
      }
      pos = start
      break
    }
  }
  const consumeTrailingStream = (): boolean => {
    skipBlankAndComments()
    if (pos < len && atMarker('...')) {
      pos += 3
      if (!consumeLineEndOrComment()) return false
      skipBlankAndComments()
    }
    return pos === len
  }

  const measureIndent = (): number | undefined => {
    let indent = 0
    while (pos + indent < len && text[pos + indent] === ' ') indent += 1
    if (pos + indent < len && text[pos + indent] === '\t') return undefined
    return indent
  }

  const decodeDoubleQuoted = (): string | undefined => {
    if (text[pos] !== '"') return undefined
    pos += 1
    let out = ''
    let escapedFloor = 0
    while (pos < len) {
      const ch = text[pos++]!
      if (ch === '"') return out
      if (ch === '\\') {
        if (pos >= len) return undefined
        const esc = text[pos++]!
        if (esc === '\n') {
          while (pos < len && isInlineWs(text[pos])) pos += 1
          continue
        }
        const simple: Record<string, string> = {
          '0': '\0', a: '\x07', b: '\b', t: '\t', '\t': '\t', n: '\n', v: '\x0b',
          f: '\f', r: '\r', e: '\x1b', ' ': ' ', '"': '"', '/': '/', '\\': '\\',
          N: '\u0085', _: '\u00a0', L: '\u2028', P: '\u2029',
        }
        if (Object.hasOwn(simple, esc)) {
          out += simple[esc]
          escapedFloor = out.length
          continue
        }
        const hexLength = esc === 'x' ? 2 : esc === 'u' ? 4 : esc === 'U' ? 8 : 0
        if (!hexLength || pos + hexLength > len) return undefined
        const hex = text.slice(pos, pos + hexLength)
        if (!/^[0-9a-fA-F]+$/u.test(hex)) return undefined
        const code = Number.parseInt(hex, 16)
        if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return undefined
        pos += hexLength
        out += String.fromCodePoint(code)
        escapedFloor = out.length
        continue
      }
      if (ch === '\n') {
        let trim = out.length
        while (trim > escapedFloor && isInlineWs(out[trim - 1])) trim -= 1
        out = out.slice(0, trim)
        let breaks = 1
        while (pos < len) {
          while (pos < len && isInlineWs(text[pos])) pos += 1
          if (pos < len && text[pos] === '\n') {
            breaks += 1
            pos += 1
            continue
          }
          break
        }
        out += breaks === 1 ? ' ' : '\n'.repeat(breaks - 1)
        escapedFloor = out.length
        continue
      }
      out += ch
    }
    return undefined
  }

  const decodeSingleQuoted = (): string | undefined => {
    if (text[pos] !== "'") return undefined
    pos += 1
    let out = ''
    while (pos < len) {
      const ch = text[pos++]!
      if (ch === "'") {
        if (text[pos] === "'") {
          pos += 1
          out += "'"
          continue
        }
        return out
      }
      if (ch === '\n') {
        out = out.replace(/[ \t]+$/u, '')
        let breaks = 1
        while (pos < len) {
          while (pos < len && isInlineWs(text[pos])) pos += 1
          if (pos < len && text[pos] === '\n') {
            breaks += 1
            pos += 1
            continue
          }
          break
        }
        out += breaks === 1 ? ' ' : '\n'.repeat(breaks - 1)
        continue
      }
      out += ch
    }
    return undefined
  }

  const decodeQuoted = (): string | undefined =>
    text[pos] === '"' ? decodeDoubleQuoted() : text[pos] === "'" ? decodeSingleQuoted() : undefined

  const parseBlockScalar = (parentIndent: number): string | undefined => {
    const style = text[pos]
    if (style !== '|' && style !== '>') return undefined
    pos += 1
    let chomp: 'clip' | 'strip' | 'keep' = 'clip'
    let explicitIndent: number | undefined
    for (let i = 0; i < 2 && pos < len; i += 1) {
      const ch = text[pos]
      if ((ch === '-' || ch === '+') && chomp === 'clip') {
        chomp = ch === '-' ? 'strip' : 'keep'
        pos += 1
      } else if (ch !== undefined && ch >= '1' && ch <= '9' && explicitIndent === undefined) {
        explicitIndent = Number(ch)
        pos += 1
      } else {
        break
      }
    }
    if (!consumeLineEndOrComment()) return undefined

    let contentIndent = explicitIndent !== undefined ? parentIndent + explicitIndent : undefined
    if (contentIndent === undefined) {
      let scan = pos
      let widestBlank = 0
      while (scan < len) {
        let spaces = 0
        while (scan + spaces < len && text[scan + spaces] === ' ') spaces += 1
        if (scan + spaces >= len || text[scan + spaces] === '\n') {
          if (spaces > widestBlank) widestBlank = spaces
          scan += spaces + (scan + spaces < len ? 1 : 0)
          continue
        }
        if (spaces > parentIndent) {
          if (widestBlank > spaces) return undefined
          contentIndent = spaces
        }
        break
      }
    }
    if (contentIndent === undefined) {
      let trailing = 0
      while (pos < len) {
        let spaces = 0
        while (pos + spaces < len && text[pos + spaces] === ' ') spaces += 1
        if (pos + spaces >= len || text[pos + spaces] === '\n') {
          trailing += 1
          pos += spaces + (pos + spaces < len ? 1 : 0)
          continue
        }
        break
      }
      return chomp === 'keep' ? '\n'.repeat(trailing) : ''
    }

    const lines: Array<{ blank: boolean; text: string }> = []
    while (pos < len) {
      if (parentIndent < 0 && (atMarker('---') || atMarker('...'))) break
      let spaces = 0
      while (pos + spaces < len && text[pos + spaces] === ' ') spaces += 1
      const lineEnd = text.indexOf('\n', pos)
      const end = lineEnd < 0 ? len : lineEnd
      if (pos + spaces === end) {
        lines.push({ blank: true, text: spaces > contentIndent ? ' '.repeat(spaces - contentIndent) : '' })
        pos = lineEnd < 0 ? len : lineEnd + 1
        continue
      }
      if (spaces < contentIndent) break
      lines.push({ blank: false, text: text.slice(pos + contentIndent, end) })
      pos = lineEnd < 0 ? len : lineEnd + 1
    }

    let trailing = 0
    while (lines.length > 0 && lines[lines.length - 1]!.blank && lines[lines.length - 1]!.text === '') {
      lines.pop()
      trailing += 1
    }
    let out = ''
    if (style === '|') {
      out = lines.map(entry => entry.text).join('\n')
    } else {
      for (let i = 0; i < lines.length; i += 1) {
        const entry = lines[i]!
        if (i > 0) {
          const prev = lines[i - 1]!
          const moreIndented = (s: string) => s.startsWith(' ') || s.startsWith('\t')
          out += prev.blank || entry.blank || moreIndented(prev.text) || moreIndented(entry.text) ? '\n' : ' '
        }
        if (!entry.blank) out += entry.text
      }
    }
    if (chomp === 'strip') return out
    if (chomp === 'keep') return out + (lines.length > 0 ? '\n' : '') + '\n'.repeat(trailing)
    return lines.length > 0 ? out + '\n' : ''
  }

  const skipFlowWsAndComments = (): boolean => {
    while (pos < len) {
      if (atMarker('---') || atMarker('...')) return false
      const ch = text[pos]
      if (ch === ' ' || ch === '\t' || ch === '\n') {
        pos += 1
        continue
      }
      if (ch === '#') {
        skipLineRemainder()
        continue
      }
      break
    }
    return true
  }

  const skipFlowCollection = (depth = 0): boolean => {
    if (depth > 128) return false
    const close = text[pos] === '{' ? '}' : text[pos] === '[' ? ']' : undefined
    if (!close) return false
    pos += 1
    while (pos < len) {
      if (!skipFlowWsAndComments() || pos >= len) return false
      const ch = text[pos]!
      if (ch === close) {
        pos += 1
        return true
      }
      if (ch === '{' || ch === '[') {
        if (!skipFlowCollection(depth + 1)) return false
        continue
      }
      if (ch === '"' || ch === "'") {
        if (decodeQuoted() === undefined) return false
        continue
      }
      pos += 1
    }
    return false
  }

  const readFlowPlainScalar = (forKey: boolean): string | undefined => {
    const endsFlowColon = (i: number) =>
      i >= len || isInlineWs(text[i]) || text[i] === '\n' || isFlowDelimiter(text[i])
    let raw = ''
    while (pos < len) {
      if (atMarker('---') || atMarker('...')) return undefined
      const ch = text[pos]!
      if (isFlowDelimiter(ch)) break
      if (ch === ':' && endsFlowColon(pos + 1)) {
        if (forKey) break
        return undefined
      }
      if (ch === '#' && raw.length > 0 && (raw.endsWith(' ') || raw.endsWith('\t'))) break
      if (ch === '\n') {
        raw = raw.replace(/[ \t]+$/u, '')
        pos += 1
        let breaks = 1
        while (pos < len) {
          if (atMarker('---') || atMarker('...')) return undefined
          skipInlineWs()
          if (pos < len && text[pos] === '\n') {
            breaks += 1
            pos += 1
            continue
          }
          break
        }
        if (pos >= len || isFlowDelimiter(text[pos]) || text[pos] === '#') break
        if (forKey && text[pos] === ':' && endsFlowColon(pos + 1)) break
        raw += breaks === 1 ? ' ' : '\n'.repeat(breaks - 1)
        continue
      }
      raw += ch
      pos += 1
    }
    const trimmed = raw.replace(/[ \t]+$/u, '')
    return trimmed.length > 0 ? trimmed : undefined
  }

  const parseFlowRootMapping = (): YamlManifestHeader | undefined => {
    if (text[pos] !== '{') return undefined
    pos += 1
    const seen = new Set<string>()
    const header: YamlManifestHeader = {}
    let expectEntry = false
    while (pos < len) {
      if (!skipFlowWsAndComments() || pos >= len) return undefined
      if (text[pos] === '}') {
        pos += 1
        return consumeTrailingStream() ? header : undefined
      }
      if (expectEntry || isNodeProperty(text[pos])) return undefined
      const quotedKey = text[pos] === '"' || text[pos] === "'"
      const key = quotedKey ? decodeQuoted() : readFlowPlainScalar(true)
      if (key === undefined || seen.has(key)) return undefined
      seen.add(key)
      if (!skipFlowWsAndComments() || text[pos] !== ':') return undefined
      pos += 1
      if (!quotedKey && pos < len && !isInlineWs(text[pos]) && text[pos] !== '\n' && !isFlowDelimiter(text[pos])) {
        return undefined
      }
      if (!skipFlowWsAndComments()) return undefined
      const ch = text[pos]
      let value: string | undefined
      if (ch === ',' || ch === '}') {
        value = undefined
      } else if (isNodeProperty(ch)) {
        return undefined
      } else if (ch === '"' || ch === "'") {
        value = decodeQuoted()
        if (value === undefined) return undefined
      } else if (ch === '{' || ch === '[') {
        if (!skipFlowCollection(1)) return undefined
      } else {
        value = readFlowPlainScalar(false)
        if (value === undefined) return undefined
      }
      if (key === 'apiVersion') header.apiVersion = value
      else if (key === 'kind') header.kind = value
      if (!skipFlowWsAndComments()) return undefined
      if (text[pos] === ',') {
        pos += 1
        continue
      }
      if (text[pos] === '}') {
        pos += 1
        return consumeTrailingStream() ? header : undefined
      }
      expectEntry = true
    }
    return undefined
  }

  const readBlockPlainScalar = (minIndent: number): string | undefined => {
    const readLine = (): string | undefined => {
      let segment = ''
      while (pos < len && text[pos] !== '\n') {
        const ch = text[pos]!
        if (ch === '#' && segment.length > 0 && (segment.endsWith(' ') || segment.endsWith('\t'))) {
          while (pos < len && text[pos] !== '\n') pos += 1
          break
        }
        if (ch === ':' && isBlockIndicatorEnd(pos + 1)) return undefined
        segment += ch
        pos += 1
      }
      if (pos < len && text[pos] === '\n') pos += 1
      return segment.replace(/[ \t]+$/u, '')
    }
    let raw = readLine()
    if (raw === undefined) return undefined
    while (pos < len) {
      const saved = pos
      let breaks = 1
      while (pos < len) {
        const lineIndent = measureIndent()
        if (lineIndent === undefined) {
          pos = saved
          return undefined
        }
        if (pos + lineIndent >= len || text[pos + lineIndent] === '\n') {
          breaks += 1
          pos = pos + lineIndent + (pos + lineIndent < len ? 1 : 0)
          continue
        }
        break
      }
      if (pos >= len || atMarker('---') || atMarker('...')) {
        pos = saved
        break
      }
      const lineIndent = measureIndent()
      if (lineIndent === undefined) return undefined
      if (lineIndent < minIndent || text[pos + lineIndent] === '#') {
        pos = saved
        break
      }
      pos += lineIndent
      const line = readLine()
      if (line === undefined) return undefined
      raw += (breaks === 1 ? ' ' : '\n'.repeat(breaks - 1)) + line
    }
    return raw.length > 0 ? raw : undefined
  }

  const skipNestedBlock = (parentIndent: number): boolean => {
    while (pos < len) {
      skipBlankAndComments()
      if (pos >= len || atMarker('---') || atMarker('...')) break
      const lineIndent = measureIndent()
      if (lineIndent === undefined) return false
      const atSameSequence = lineIndent === parentIndent
        && text[pos + lineIndent] === '-'
        && isBlockIndicatorEnd(pos + lineIndent + 1)
      if (lineIndent <= parentIndent && !atSameSequence) break
      pos += lineIndent
      let atTokenStart = true
      while (pos < len && text[pos] !== '\n') {
        const ch = text[pos]!
        if (ch === '#' && (atTokenStart || isInlineWs(text[pos - 1]))) {
          while (pos < len && text[pos] !== '\n') pos += 1
          break
        }
        if (atTokenStart && (ch === '"' || ch === "'")) {
          if (decodeQuoted() === undefined) return false
          skipInlineWs()
          if (text[pos] === ':') {
            pos += 1
            skipInlineWs()
            atTokenStart = true
          } else {
            atTokenStart = false
          }
          continue
        }
        if (atTokenStart && (ch === '{' || ch === '[')) {
          if (!skipFlowCollection(1)) return false
          atTokenStart = false
          continue
        }
        if (atTokenStart && (ch === '|' || ch === '>')) {
          if (parseBlockScalar(lineIndent) === undefined) return false
          break
        }
        if (ch === ':' && isBlockIndicatorEnd(pos + 1)) {
          pos += 1
          skipInlineWs()
          atTokenStart = true
          continue
        }
        if (atTokenStart && (ch === '-' || ch === '?') && isBlockIndicatorEnd(pos + 1)) {
          pos += 1
          skipInlineWs()
          atTokenStart = true
          continue
        }
        if (isInlineWs(ch)) {
          pos += 1
          continue
        }
        atTokenStart = false
        pos += 1
      }
      if (pos < len && text[pos] === '\n') pos += 1
    }
    return true
  }

  // Skip leading comments, blank lines, and YAML directives before the document start.
  while (pos < len) {
    skipBlankAndComments()
    if (pos < len && text[pos] === '%' && (pos === 0 || text[pos - 1] === '\n')) {
      skipLineRemainder()
      continue
    }
    break
  }
  if (pos < len && atMarker('---')) {
    pos += 3
    skipInlineWs()
    if (pos < len && text[pos] === '#') skipLineRemainder()
    else if (pos < len && text[pos] === '\n') pos += 1
  }
  skipBlankAndComments()
  if (pos >= len || atMarker('...')) return undefined
  if (text[pos] === '{') return parseFlowRootMapping()
  if (text[pos] === '[') return undefined

  const rootIndent = measureIndent()
  if (rootIndent === undefined) return undefined
  if (text[pos + rootIndent] === '-' && isBlockIndicatorEnd(pos + rootIndent + 1)) return undefined

  const seen = new Set<string>()
  const header: YamlManifestHeader = {}
  while (pos < len) {
    skipBlankAndComments()
    if (pos >= len) break
    if (atMarker('...')) return consumeTrailingStream() ? header : undefined
    if (atMarker('---')) return undefined
    const indent = measureIndent()
    if (indent !== rootIndent) return undefined
    pos += indent

    let key: string | undefined
    const first = text[pos]
    if (isNodeProperty(first)) return undefined
    const quotedKey = first === '"' || first === "'"
    if (quotedKey) {
      key = decodeQuoted()
      if (key === undefined) return undefined
      skipInlineWs()
      if (text[pos] !== ':') return undefined
      pos += 1
    } else {
      const start = pos
      let colon = -1
      while (pos < len && text[pos] !== '\n') {
        const ch = text[pos]!
        if (ch === '#' && pos > start && isInlineWs(text[pos - 1])) break
        if (ch === ':' && isBlockIndicatorEnd(pos + 1)) {
          colon = pos
          break
        }
        pos += 1
      }
      if (colon < 0) return undefined
      key = text.slice(start, colon).replace(/[ \t]+$/u, '')
      pos = colon + 1
    }
    if (!quotedKey && !isBlockIndicatorEnd(pos)) return undefined
    if (key.length === 0 || seen.has(key)) return undefined
    seen.add(key)

    const wantsHeaderValue = key === 'apiVersion' || key === 'kind'
    skipInlineWs()
    const ch = text[pos]
    let value: string | undefined
    if (pos >= len || ch === '\n' || ch === '#') {
      if (!consumeLineEndOrComment()) return undefined
      skipBlankAndComments()
      if (pos < len && !atMarker('---') && !atMarker('...')) {
        const nextIndent = measureIndent()
        if (nextIndent === undefined) return undefined
        const nextAtSequence = nextIndent === rootIndent
          && text[pos + nextIndent] === '-'
          && isBlockIndicatorEnd(pos + nextIndent + 1)
        if (nextIndent > rootIndent || nextAtSequence) {
          if (wantsHeaderValue && nextIndent > rootIndent) {
            const saved = pos
            pos += nextIndent
            const nextCh = text[pos]
            if (isNodeProperty(nextCh)) return undefined
            if (nextCh === '"' || nextCh === "'") {
              const parsed = decodeQuoted()
              if (parsed === undefined) return undefined
              if (consumeLineEndOrComment()) {
                skipBlankAndComments()
                const followIndent = pos < len && !atMarker('---') && !atMarker('...') ? measureIndent() : 0
                if (followIndent !== undefined && followIndent <= rootIndent) {
                  value = parsed
                } else {
                  pos = saved
                  if (!skipNestedBlock(rootIndent)) return undefined
                }
              } else {
                pos = saved
                if (!skipNestedBlock(rootIndent)) return undefined
              }
            } else if (nextCh === '|' || nextCh === '>') {
              value = parseBlockScalar(rootIndent)
              if (value === undefined) return undefined
            } else if (nextCh === '{' || nextCh === '[' || ((nextCh === '-' || nextCh === '?') && isBlockIndicatorEnd(pos + 1))) {
              pos = saved
              if (!skipNestedBlock(rootIndent)) return undefined
            } else {
              const parsed = readBlockPlainScalar(rootIndent + 1)
              if (parsed !== undefined) {
                value = parsed
              } else {
                pos = saved
                if (!skipNestedBlock(rootIndent)) return undefined
              }
            }
          } else if (!skipNestedBlock(rootIndent)) {
            return undefined
          }
        }
      }
    } else if (isNodeProperty(ch)) {
      return undefined
    } else if (ch === '|' || ch === '>') {
      value = parseBlockScalar(rootIndent)
      if (value === undefined) return undefined
    } else if (ch === '"' || ch === "'") {
      value = decodeQuoted()
      if (value === undefined || !consumeLineEndOrComment()) return undefined
    } else if (ch === '{' || ch === '[') {
      if (!skipFlowCollection(1) || !consumeLineEndOrComment()) return undefined
    } else {
      value = readBlockPlainScalar(rootIndent + 1)
      if (value === undefined) return undefined
    }

    if (key === 'apiVersion') header.apiVersion = value
    else if (key === 'kind') header.kind = value
  }
  return header
}
