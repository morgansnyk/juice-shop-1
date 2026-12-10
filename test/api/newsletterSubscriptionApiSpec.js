/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')

const jsonHeader = { 'content-type': 'application/json' }
const REST_URL = 'http://localhost:3000/rest'

describe('/rest/newsletter-subscription', () => {
  it('POST subscribes a new email address', () => {
    return frisby.post(REST_URL + '/newsletter-subscription', {
      headers: jsonHeader,
      body: { email: 'subscriber@test.com' }
    })
      .expect('status', 201)
      .expect('header', 'content-type', /application\/json/)
      .then(({ json }) => {
        expect(json.status).toBe('success')
        expect(json.data.email).toBe('subscriber@test.com')
      })
  })

  it('POST rejects a duplicate subscription', () => {
    return frisby.post(REST_URL + '/newsletter-subscription', {
      headers: jsonHeader,
      body: { email: 'duplicate@test.com' }
    })
      .expect('status', 201)
      .then(() => {
        return frisby.post(REST_URL + '/newsletter-subscription', {
          headers: jsonHeader,
          body: { email: 'duplicate@test.com' }
        })
          .expect('status', 409)
          .then(({ json }) => {
            expect(json.status).toBe('error')
          })
      })
  })

  it('POST rejects an invalid email address', () => {
    return frisby.post(REST_URL + '/newsletter-subscription', {
      headers: jsonHeader,
      body: { email: 'not-an-email' }
    })
      .expect('status', 400)
      .then(({ json }) => {
        expect(json.status).toBe('error')
        expect(json.message).toBe('Invalid email address')
      })
  })

  it('POST rejects a missing email address', () => {
    return frisby.post(REST_URL + '/newsletter-subscription', {
      headers: jsonHeader,
      body: {}
    })
      .expect('status', 400)
      .then(({ json }) => {
        expect(json.status).toBe('error')
        expect(json.message).toBe('Invalid email address')
      })
  })
})
