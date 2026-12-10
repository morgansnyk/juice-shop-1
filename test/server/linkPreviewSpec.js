/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const chai = require('chai')
const expect = chai.expect

describe('linkPreview', () => {
  const linkPreview = require('../../lib/linkPreview')

  describe('extractUrl', () => {
    it('returns null for messages without a URL', () => {
      expect(linkPreview.extractUrl('Great juice, would buy again!')).to.equal(null)
    })

    it('returns null for non-string messages', () => {
      expect(linkPreview.extractUrl(undefined)).to.equal(null)
      expect(linkPreview.extractUrl({ $ne: 1 })).to.equal(null)
    })

    it('returns the first http(s) URL in a message', () => {
      expect(linkPreview.extractUrl('See https://owasp.org/ and https://example.com/')).to.equal('https://owasp.org/')
    })

    it('strips trailing punctuation from the URL', () => {
      expect(linkPreview.extractUrl('Check out (https://example.com/page).')).to.equal('https://example.com/page')
    })

    it('ignores non-http schemes', () => {
      expect(linkPreview.extractUrl('ftp://example.com/file file:///etc/passwd')).to.equal(null)
    })
  })

  describe('isPrivateAddress', () => {
    it('blocks loopback, private and link-local IPv4 ranges', () => {
      ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255'].forEach(ip => {
        expect(linkPreview.isPrivateAddress(ip), ip).to.equal(true)
      })
    })

    it('allows public IPv4 addresses', () => {
      ['8.8.8.8', '1.1.1.1', '172.32.0.1', '93.184.216.34'].forEach(ip => {
        expect(linkPreview.isPrivateAddress(ip), ip).to.equal(false)
      })
    })

    it('blocks loopback, unique-local, link-local and mapped IPv6 addresses', () => {
      ['::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '2002:7f00:1::'].forEach(ip => {
        expect(linkPreview.isPrivateAddress(ip), ip).to.equal(true)
      })
    })

    it('allows public IPv6 addresses', () => {
      ['2606:4700:4700::1111', '2a00:1450:4001:80b::200e', '::ffff:8.8.8.8'].forEach(ip => {
        expect(linkPreview.isPrivateAddress(ip), ip).to.equal(false)
      })
    })

    it('treats unparseable input as private', () => {
      expect(linkPreview.isPrivateAddress('not-an-ip')).to.equal(true)
      expect(linkPreview.isPrivateAddress(null)).to.equal(true)
    })
  })

  describe('parseHtml', () => {
    it('extracts <title> and <meta name="description">', () => {
      const html = '<html><head><title>OWASP Juice Shop</title><meta name="description" content="Probably the most modern and sophisticated insecure web application"></head><body></body></html>'
      expect(linkPreview.parseHtml(html)).to.deep.equal({
        title: 'OWASP Juice Shop',
        description: 'Probably the most modern and sophisticated insecure web application'
      })
    })

    it('prefers Open Graph tags regardless of attribute order', () => {
      const html = '<head><title>Fallback</title><meta content="OG Title" property="og:title"><meta content=\'OG Description\' property=\'og:description\'><meta name="description" content="Plain"></head>'
      expect(linkPreview.parseHtml(html)).to.deep.equal({ title: 'OG Title', description: 'OG Description' })
    })

    it('decodes entities, strips markup and collapses whitespace', () => {
      const html = '<title>  Apples &amp; <b>Oranges</b>\n &#x1F34E; &#169; </title>'
      expect(linkPreview.parseHtml(html).title).to.equal('Apples & Oranges 🍎 ©')
    })

    it('truncates overly long values', () => {
      const html = '<title>' + 'a'.repeat(500) + '</title><meta name="description" content="' + 'b'.repeat(1000) + '">'
      const result = linkPreview.parseHtml(html)
      expect(result.title.length).to.equal(200)
      expect(result.description.length).to.equal(300)
    })

    it('returns nulls when nothing is found', () => {
      expect(linkPreview.parseHtml('<html><body>no head</body></html>')).to.deep.equal({ title: null, description: null })
      expect(linkPreview.parseHtml(undefined)).to.deep.equal({ title: null, description: null })
    })
  })

  describe('fetchPreview', () => {
    it('refuses non-http(s) URLs', async () => {
      expect(await linkPreview.fetchPreview('file:///etc/passwd')).to.equal(null)
      expect(await linkPreview.fetchPreview('gopher://example.com/')).to.equal(null)
    })

    it('refuses URLs with embedded credentials', async () => {
      expect(await linkPreview.fetchPreview('http://user:pass@example.com/')).to.equal(null)
    })

    it('refuses http:// URLs on non-default ports as they cannot be upgraded to HTTPS', async () => {
      expect(await linkPreview.fetchPreview('http://example.com:8080/')).to.equal(null)
    })

    it('refuses loopback and private hosts in any notation', async () => {
      const urls = [
        'http://localhost:3000/',
        'http://127.0.0.1:3000/',
        'http://[::1]:3000/',
        'http://0x7f000001/',
        'http://2130706433/',
        'http://127.1/',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/',
        'http://192.168.0.1/',
        'http://[::ffff:127.0.0.1]/'
      ]
      for (const url of urls) {
        expect(await linkPreview.fetchPreview(url), url).to.equal(null)
      }
    })
  })

  describe('fromMessage', () => {
    it('resolves to null for messages without a URL', async () => {
      expect(await linkPreview.fromMessage('Lorem Ipsum')).to.equal(null)
    })

    it('resolves to null for non-string messages', async () => {
      expect(await linkPreview.fromMessage({ $gt: '' })).to.equal(null)
    })

    it('resolves to null when the URL points to an internal host', async () => {
      expect(await linkPreview.fromMessage('Look at http://127.0.0.1:3000/rest/admin/application-configuration')).to.equal(null)
    })
  })
})
