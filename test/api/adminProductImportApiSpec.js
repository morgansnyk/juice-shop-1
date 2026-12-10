/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')
const config = require('config')
const fs = require('fs')
const path = require('path')
const { execSync } = require('child_process')

const jsonHeader = { 'content-type': 'application/json' }
const REST_URL = 'http://localhost:3000/rest'
const FIXTURE_DIR = path.resolve(__dirname, '../files/product-import-fixture')
const FIXTURE_ZIP = path.resolve(__dirname, '../files/product-import.zip')

function buildFixtureZip () {
  fs.mkdirSync(FIXTURE_DIR, { recursive: true })
  fs.writeFileSync(path.join(FIXTURE_DIR, 'catalog.json'), JSON.stringify({
    products: [{
      name: 'Imported Test Juice',
      description: 'A juice imported via bulk upload.',
      price: 2.99,
      deluxePrice: 1.99,
      image: 'imported_juice.png',
      quantity: 42,
      limitPerUser: 3
    }]
  }))
  fs.writeFileSync(path.join(FIXTURE_DIR, 'imported_juice.png'), Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
    0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
    0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82
  ]))
  execSync(`cd "${FIXTURE_DIR}" && zip -r "${FIXTURE_ZIP}" catalog.json imported_juice.png`)
}

describe('/rest/admin/products/import', () => {
  beforeAll(() => {
    buildFixtureZip()
  })

  afterAll(() => {
    fs.rmSync(FIXTURE_DIR, { recursive: true, force: true })
    if (fs.existsSync(FIXTURE_ZIP)) {
      fs.unlinkSync(FIXTURE_ZIP)
    }
  })

  it('POST product import is forbidden for unauthenticated user', () => {
    const form = frisby.formData()
    form.append('file', fs.createReadStream(FIXTURE_ZIP))

    return frisby.post(REST_URL + '/admin/products/import', {
      headers: { 'Content-Type': form.getHeaders()['content-type'] },
      body: form
    })
      .expect('status', 403)
  })

  it('POST product import is forbidden for non-admin user', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'jim@' + config.get('application.domain'),
        password: 'ncc-1701'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        const form = frisby.formData()
        form.append('file', fs.createReadStream(FIXTURE_ZIP))

        return frisby.post(REST_URL + '/admin/products/import', {
          headers: {
            Authorization: 'Bearer ' + jsonLogin.authentication.token,
            'Content-Type': form.getHeaders()['content-type']
          },
          body: form
        })
          .expect('status', 403)
      })
  })

  it('POST product import succeeds for admin with valid zip', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        const form = frisby.formData()
        form.append('file', fs.createReadStream(FIXTURE_ZIP))

        return frisby.post(REST_URL + '/admin/products/import', {
          headers: {
            Authorization: 'Bearer ' + jsonLogin.authentication.token,
            'Content-Type': form.getHeaders()['content-type']
          },
          body: form
        })
          .expect('status', 200)
          .expect('header', 'content-type', /application\/json/)
          .then(({ json }) => {
            expect(json.status).toBe('success')
            expect(json.data.imported).toBe(1)
            expect(json.data.extractedFiles).toBe(1)
            expect(json.data.products[0].name).toBe('Imported Test Juice')
          })
      })
  })

  it('POST product import rejects non-zip files', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        const form = frisby.formData()
        form.append('file', fs.createReadStream(path.resolve(__dirname, '../files/validSizeAndTypeForClient.pdf')))

        return frisby.post(REST_URL + '/admin/products/import', {
          headers: {
            Authorization: 'Bearer ' + jsonLogin.authentication.token,
            'Content-Type': form.getHeaders()['content-type']
          },
          body: form
        })
          .expect('status', 400)
          .then(({ json }) => {
            expect(json.status).toBe('error')
            expect(json.message).toBe('File must be a ZIP archive')
          })
      })
  })
})
