/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')
const config = require('config')

const jsonHeader = { 'content-type': 'application/json' }
const REST_URL = 'http://localhost:3000/rest'

describe('/rest/admin/products/search', () => {
  it('GET product search is forbidden for unauthenticated user', () => {
    return frisby.get(REST_URL + '/admin/products/search?pattern=juice', {
      headers: jsonHeader
    })
      .expect('status', 403)
  })

  it('GET product search is forbidden for non-admin user', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'jim@' + config.get('application.domain'),
        password: 'ncc-1701'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/products/search?pattern=juice', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 403)
      })
  })

  it('GET product search returns matching products for admin', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/products/search?pattern=Apple', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 200)
          .expect('header', 'content-type', /application\/json/)
          .then(({ json }) => {
            expect(json.data.length).toBeGreaterThan(0)
            expect(json.data[0].name).toBe('Apple Juice (1000ml)')
          })
      })
  })

  it('GET product search matches product descriptions', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/products/search?pattern=all-time%20classic', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 200)
          .then(({ json }) => {
            expect(json.data.length).toBe(1)
            expect(json.data[0].name).toBe('Apple Juice (1000ml)')
          })
      })
  })

  it('GET product search with invalid pattern returns error', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/products/search?pattern=[', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 400)
          .then(({ json }) => {
            expect(json.status).toBe('error')
            expect(json.message).toBe('Invalid filter pattern')
          })
      })
  })

  it('GET product search with empty pattern returns all products', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/products/search?q=', {
          headers: jsonHeader
        })
          .expect('status', 200)
          .then(({ json: allProducts }) => {
            return frisby.get(REST_URL + '/admin/products/search?pattern=', {
              headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
            })
              .expect('status', 200)
              .then(({ json }) => {
                expect(json.data.length).toBe(allProducts.data.length)
              })
          })
      })
  })
})
