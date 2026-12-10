/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')
const config = require('config')

const jsonHeader = { 'content-type': 'application/json' }
const REST_URL = 'http://localhost:3000/rest'

describe('/rest/user/account-export', () => {
  it('GET account export is forbidden for unauthenticated user', () => {
    return frisby.get(REST_URL + '/user/account-export', {
      headers: jsonHeader
    })
      .expect('status', 500)
  })

  it('GET account export returns profile and order history for authenticated user', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'admin@' + config.get('application.domain'),
        password: 'admin123'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/user/account-export', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 200)
          .expect('header', 'content-type', /application\/json/)
          .then(({ json }) => {
            expect(json.status).toBe('success')
            expect(json.data.profile.email).toBe('admin@' + config.get('application.domain'))
            expect(json.data.profile.role).toBe('admin')
            expect(json.data.orderHistory.length).toBeGreaterThan(0)
            expect(json.data.orderHistory[0].totalPrice).toBe(8.96)
            expect(json.data.orderHistory[0].products[0].name).toBe('Apple Juice (1000ml)')
          })
      })
  })

  it('GET account export returns empty order history for user with no orders', () => {
    return frisby.post(REST_URL + '/user/login', {
      headers: jsonHeader,
      body: {
        email: 'jim@' + config.get('application.domain'),
        password: 'ncc-1701'
      }
    })
      .expect('status', 200)
      .then(({ json: jsonLogin }) => {
        return frisby.get(REST_URL + '/user/account-export', {
          headers: { Authorization: 'Bearer ' + jsonLogin.authentication.token, 'content-type': 'application/json' }
        })
          .expect('status', 200)
          .then(({ json }) => {
            expect(json.data.profile.email).toBe('jim@' + config.get('application.domain'))
            expect(json.data.orderHistory).toEqual([])
          })
      })
  })
})
