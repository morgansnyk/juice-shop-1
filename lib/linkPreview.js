/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

/*
 * Server-side link previews for product reviews.
 *
 * Extracts the first http(s) URL from a review message, fetches the page and
 * returns its title and description. The fetch is deliberately restrictive to
 * avoid being abused as an SSRF primitive:
 *   - only http:// and https:// URLs, no credentials in the URL
 *   - the page is always fetched over HTTPS (http:// links are upgraded) so the
 *     server never makes cleartext requests on behalf of a user
 *   - host names are resolved up-front and every resolved address must be a
 *     public unicast address (no loopback, private, link-local, multicast, ...)
 *   - the request is made against the resolved IP (with the original host name
 *     in the Host/SNI headers) so a DNS rebinding between check and use is not
 *     possible
 *   - redirects are followed only a few times and every hop is re-validated
 *   - hard timeout, bounded response size and text/html responses only
 */

const https = require('https')
const dns = require('dns')
const net = require('net')
const { URL } = require('url')

const TIMEOUT_MS = 3000
const MAX_REDIRECTS = 3
const MAX_BODY_BYTES = 512 * 1024
const MAX_URL_LENGTH = 2048
const MAX_TITLE_LENGTH = 200
const MAX_DESCRIPTION_LENGTH = 300
const USER_AGENT = 'OWASP-Juice-Shop-LinkPreview/1.0'

const URL_PATTERN = /https?:\/\/[^\s<>"'`]+/i
const TRAILING_PUNCTUATION = /[.,;:!?)\]}>]+$/

const NAMED_ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }

/**
 * Returns the first http(s) URL contained in the given message, or null.
 */
function extractUrl (message) {
  if (typeof message !== 'string') return null
  const match = URL_PATTERN.exec(message)
  if (!match) return null
  const url = match[0].replace(TRAILING_PUNCTUATION, '')
  if (url.length > MAX_URL_LENGTH) return null
  return url
}

function parseIpv4 (address) {
  const parts = address.split('.')
  if (parts.length !== 4) return null
  const octets = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const value = Number(part)
    if (value > 255) return null
    octets.push(value)
  }
  return octets
}

function isPrivateIpv4 (octets) {
  const [a, b] = octets
  if (a === 0) return true // 0.0.0.0/8 "this" network
  if (a === 10) return true // 10.0.0.0/8
  if (a === 127) return true // 127.0.0.0/8 loopback
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local (incl. cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12
  if (a === 192 && b === 168) return true // 192.168.0.0/16
  if (a === 192 && b === 0 && (octets[2] === 0 || octets[2] === 2)) return true // 192.0.0.0/24, 192.0.2.0/24
  if (a === 198 && (b === 18 || b === 19)) return true // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && octets[2] === 100) return true // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && octets[2] === 113) return true // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
  return false
}

function expandIpv6 (address) {
  let addr = address.toLowerCase()
  const zoneIndex = addr.indexOf('%')
  if (zoneIndex !== -1) addr = addr.substring(0, zoneIndex)

  // Convert a trailing dotted IPv4 (e.g. ::ffff:127.0.0.1) into two hex groups
  const lastColon = addr.lastIndexOf(':')
  const tail = addr.substring(lastColon + 1)
  if (tail.indexOf('.') !== -1) {
    const octets = parseIpv4(tail)
    if (!octets) return null
    const hi = ((octets[0] << 8) | octets[1]).toString(16)
    const lo = ((octets[2] << 8) | octets[3]).toString(16)
    addr = addr.substring(0, lastColon + 1) + hi + ':' + lo
  }

  const halves = addr.split('::')
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(':') : []
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - head.length - rest.length
  if (halves.length === 2 && missing < 1) return null
  if (halves.length === 1 && head.length !== 8) return null
  const groups = head.concat(new Array(halves.length === 2 ? missing : 0).fill('0'), rest)
  const result = []
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null
    result.push(parseInt(group, 16))
  }
  return result
}

function isPrivateIpv6 (groups) {
  const allZeroPrefix = groups.slice(0, 5).every(g => g === 0)
  if (allZeroPrefix && groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) return true // :: and ::1
  if (allZeroPrefix && groups[5] === 0xffff) { // ::ffff:a.b.c.d IPv4-mapped
    return isPrivateIpv4([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff])
  }
  if (groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every(g => g === 0)) { // 64:ff9b::/96 NAT64
    return isPrivateIpv4([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff])
  }
  if (groups[0] === 0x2002) { // 2002::/16 6to4 embeds an IPv4 address
    return isPrivateIpv4([groups[1] >> 8, groups[1] & 0xff, groups[2] >> 8, groups[2] & 0xff])
  }
  if ((groups[0] & 0xfe00) === 0xfc00) return true // fc00::/7 unique local
  if ((groups[0] & 0xffc0) === 0xfe80) return true // fe80::/10 link-local
  if ((groups[0] & 0xff00) === 0xff00) return true // ff00::/8 multicast
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true // 2001:db8::/32 documentation
  return false
}

/**
 * Returns true when the given IP address must not be contacted by the preview
 * fetcher (loopback, private, link-local, multicast, reserved or unparseable).
 */
function isPrivateAddress (address) {
  if (typeof address !== 'string') return true
  const ipv4 = parseIpv4(address)
  if (ipv4) return isPrivateIpv4(ipv4)
  const ipv6 = expandIpv6(address)
  if (ipv6) return isPrivateIpv6(ipv6)
  return true
}

function decodeEntities (text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (entity, body) => {
    const lower = body.toLowerCase()
    if (lower.charAt(0) === '#') {
      const codePoint = lower.charAt(1) === 'x' ? parseInt(lower.substring(2), 16) : parseInt(lower.substring(1), 10)
      if (!Number.isFinite(codePoint) || codePoint <= 0 || codePoint > 0x10ffff) return ''
      try {
        return String.fromCodePoint(codePoint)
      } catch (e) {
        return ''
      }
    }
    return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, lower) ? NAMED_ENTITIES[lower] : entity
  })
}

function cleanText (text, maxLength) {
  if (typeof text !== 'string') return null
  // Strip any markup and control characters, decode entities, collapse whitespace
  let cleaned = decodeEntities(text.replace(/<[^>]*>/g, ' '))
  // eslint-disable-next-line no-control-regex
  cleaned = cleaned.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim()
  if (!cleaned) return null
  return cleaned.length > maxLength ? cleaned.substring(0, maxLength - 1).trim() + '…' : cleaned
}

function parseAttributes (tag) {
  const attributes = {}
  const pattern = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g
  let match
  while ((match = pattern.exec(tag)) !== null) {
    const name = match[1].toLowerCase()
    const value = match[2] !== undefined ? match[2] : (match[3] !== undefined ? match[3] : match[4])
    if (!Object.prototype.hasOwnProperty.call(attributes, name)) {
      attributes[name] = value
    }
  }
  return attributes
}

/**
 * Extracts { title, description } from an HTML document. Open Graph tags are
 * preferred over the classic <title> and <meta name="description"> elements.
 */
function parseHtml (html) {
  if (typeof html !== 'string') return { title: null, description: null }
  const headEnd = html.search(/<\/head\s*>|<body[\s>]/i)
  const head = headEnd === -1 ? html : html.substring(0, headEnd)

  const meta = {}
  const metaPattern = /<meta\b[^>]*>/gi
  let match
  while ((match = metaPattern.exec(head)) !== null) {
    const attrs = parseAttributes(match[0])
    const key = attrs.property || attrs.name
    if (key && attrs.content !== undefined && !Object.prototype.hasOwnProperty.call(meta, key.toLowerCase())) {
      meta[key.toLowerCase()] = attrs.content
    }
  }

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title\s*>/i.exec(head)
  const title = cleanText(meta['og:title'], MAX_TITLE_LENGTH) ||
    cleanText(meta['twitter:title'], MAX_TITLE_LENGTH) ||
    cleanText(titleMatch ? titleMatch[1] : null, MAX_TITLE_LENGTH)
  const description = cleanText(meta['og:description'], MAX_DESCRIPTION_LENGTH) ||
    cleanText(meta['twitter:description'], MAX_DESCRIPTION_LENGTH) ||
    cleanText(meta.description, MAX_DESCRIPTION_LENGTH)

  return { title, description }
}

function parseTargetUrl (urlString) {
  let target
  try {
    target = new URL(urlString)
  } catch (e) {
    return null
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return null
  if (target.username || target.password) return null
  if (!target.hostname) return null
  if (target.protocol === 'http:') {
    // Never fetch in cleartext: upgrade to HTTPS on the default port.
    if (target.port && target.port !== '80') return null
    target.protocol = 'https:'
    target.port = ''
  }
  return target
}

async function resolvePublicAddress (hostname) {
  const bare = hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname
  if (net.isIP(bare)) {
    return isPrivateAddress(bare) ? null : { address: bare, family: net.isIP(bare) }
  }
  if (bare.toLowerCase() === 'localhost' || bare.toLowerCase().endsWith('.localhost')) return null
  let records
  try {
    records = await dns.promises.lookup(bare, { all: true })
  } catch (e) {
    return null
  }
  if (!records || records.length === 0) return null
  // Refuse if *any* record points at a non-public address so an attacker
  // cannot mix public and private records to slip past the check.
  if (records.some(record => isPrivateAddress(record.address))) return null
  return records[0]
}

function request (target, resolved) {
  return new Promise((resolve, reject) => {
    const options = {
      host: resolved.address,
      family: resolved.family,
      port: target.port ? Number(target.port) : 443,
      path: target.pathname + target.search,
      method: 'GET',
      agent: false,
      timeout: TIMEOUT_MS,
      servername: target.hostname,
      headers: {
        Host: target.host,
        Accept: 'text/html',
        'Accept-Language': 'en',
        'User-Agent': USER_AGENT
      }
    }

    const req = https.request(options, res => {
      const status = res.statusCode
      if (status >= 300 && status < 400) {
        const location = res.headers.location
        res.resume()
        return resolve({ redirect: location || null })
      }
      const contentType = String(res.headers['content-type'] || '').toLowerCase()
      if (status !== 200 || !/^(text\/html|application\/xhtml\+xml)\b/.test(contentType)) {
        res.resume()
        return resolve({ html: null })
      }
      const chunks = []
      let received = 0
      res.on('data', chunk => {
        received += chunk.length
        if (received >= MAX_BODY_BYTES) {
          chunks.push(chunk.slice(0, Math.max(0, MAX_BODY_BYTES - (received - chunk.length))))
          res.destroy()
          return resolve({ html: Buffer.concat(chunks).toString('utf8') })
        }
        chunks.push(chunk)
      })
      res.on('end', () => resolve({ html: Buffer.concat(chunks).toString('utf8') }))
      res.on('error', reject)
    })
    req.on('timeout', () => req.destroy(new Error('Link preview request timed out')))
    req.on('error', reject)
    req.end()
  })
}

/**
 * Fetches a link preview for the given URL. Resolves to
 * { url, title, description } or null when no safe preview could be produced.
 */
async function fetchPreview (urlString) {
  const originalUrl = typeof urlString === 'string' ? urlString : null
  if (!originalUrl) return null
  let current = parseTargetUrl(originalUrl)
  if (!current) return null

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const resolved = await resolvePublicAddress(current.hostname)
    if (!resolved) return null

    let result
    try {
      result = await request(current, resolved)
    } catch (e) {
      return null
    }

    if (result.redirect !== undefined) {
      if (!result.redirect) return null
      current = parseTargetUrl(new URL(result.redirect, current).toString())
      if (!current) return null
      continue
    }

    if (!result.html) return null
    const { title, description } = parseHtml(result.html)
    if (!title && !description) return null
    return { url: originalUrl, title, description }
  }
  return null
}

/**
 * Convenience wrapper: extracts the first URL from a review message and
 * fetches its preview. Never throws; resolves to null if nothing is available.
 */
async function fromMessage (message) {
  try {
    const url = extractUrl(message)
    if (!url) return null
    return await fetchPreview(url)
  } catch (e) {
    return null
  }
}

module.exports = {
  extractUrl,
  isPrivateAddress,
  parseHtml,
  fetchPreview,
  fromMessage
}
