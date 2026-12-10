/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')
const config = require('config')

const jsonHeader = { 'content-type': 'application/json' }
const REST_URL = 'http://localhost:3000/rest'

const ADMIN_EMAIL = 'admin@' + config.get('application.domain')
const ADMIN_PASSWORD = process.env.JUICE_SHOP_TEST_ADMIN_PASSWORD || 'admin123'
const JIM_EMAIL = 'jim@' + config.get('application.domain')
const JIM_PASSWORD = process.env.JUICE_SHOP_TEST_JIM_PASSWORD || 'ncc-1701'

function login (email, password) {
  return frisby.post(REST_URL + '/user/login', {
    headers: jsonHeader,
    body: { email, password }
  }).expect('status', 200)
}

describe('/rest/admin/users/search', () => {
  it('GET user search is forbidden for unauthenticated user', () => {
    return frisby.get(REST_URL + '/admin/users/search?username=admin', {
      headers: jsonHeader
    })
      .expect('status', 403)
  })

  it('GET user search is forbidden for non-admin user', () => {
    return login(JIM_EMAIL, JIM_PASSWORD)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/users/search?username=admin', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 403)
      })
  })

  it('GET user search returns matching user profile for admin', () => {
    return login(ADMIN_EMAIL, ADMIN_PASSWORD)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/users/search?username=admin', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 200)
          .expect('header', 'content-type', /application\/json/)
          .then(({ json }) => {
            expect(json.status).toBe('success')
            expect(json.data.email).toBe(ADMIN_EMAIL)
            expect(json.data.password).toBeUndefined()
          })
      })
  })

  it('GET user search returns 404 for unknown username', () => {
    return login(ADMIN_EMAIL, ADMIN_PASSWORD)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/users/search?username=doesnotexist', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 404)
          .then(({ json }) => {
            expect(json.status).toBe('error')
            expect(json.message).toBe('User not found')
          })
      })
  })

  it('GET user search returns 400 for missing username', () => {
    return login(ADMIN_EMAIL, ADMIN_PASSWORD)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/admin/users/search', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 400)
          .then(({ json }) => {
            expect(json.status).toBe('error')
            expect(json.message).toBe('Invalid username')
          })
      })
  })
})
