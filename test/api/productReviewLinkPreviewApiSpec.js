/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')
const insecurity = require('../../lib/insecurity')

const REST_URL = 'http://localhost:3000/rest'

const jsonHeader = { 'content-type': 'application/json' }
const authHeader = { Authorization: 'Bearer ' + insecurity.authorize(), 'content-type': 'application/json' }

const findReview = (reviews, message) => reviews.find(review => review.message === message)

describe('/rest/products/:id/reviews link previews', () => {
  it('PUT review without a URL is stored without a link preview', () => {
    const message = 'No link here ' + Date.now()
    return frisby.put(REST_URL + '/products/2/reviews', {
      headers: jsonHeader,
      body: { message, author: 'Anonymous' }
    })
      .expect('status', 201)
      .then(() => {
        return frisby.get(REST_URL + '/products/2/reviews')
          .expect('status', 200)
          .then(({ json }) => {
            const review = findReview(json.data, message)
            expect(review).toBeDefined()
            expect(review.linkPreview).toBeNull()
          })
      })
  })

  it('PUT review linking to the server itself does not produce a link preview (SSRF protection)', () => {
    const message = 'Internal http://127.0.0.1:3000/rest/admin/application-configuration ' + Date.now()
    return frisby.put(REST_URL + '/products/2/reviews', {
      headers: jsonHeader,
      body: { message, author: 'Anonymous' }
    })
      .expect('status', 201)
      .then(() => {
        return frisby.get(REST_URL + '/products/2/reviews')
          .expect('status', 200)
          .then(({ json }) => {
            const review = findReview(json.data, message)
            expect(review).toBeDefined()
            expect(review.linkPreview).toBeNull()
          })
      })
  })

  it('PUT review linking to localhost does not produce a link preview (SSRF protection)', () => {
    const message = 'Internal http://localhost:3000/ ' + Date.now()
    return frisby.put(REST_URL + '/products/2/reviews', {
      headers: jsonHeader,
      body: { message, author: 'Anonymous' }
    })
      .expect('status', 201)
      .then(() => {
        return frisby.get(REST_URL + '/products/2/reviews')
          .expect('status', 200)
          .then(({ json }) => {
            const review = findReview(json.data, message)
            expect(review).toBeDefined()
            expect(review.linkPreview).toBeNull()
          })
      })
  })

  it('PUT review with a non-string message still succeeds without a link preview', () => {
    return frisby.put(REST_URL + '/products/2/reviews', {
      headers: jsonHeader,
      body: { message: { $ne: 1 }, author: 'Anonymous' }
    })
      .expect('status', 201)
  })

  it('PATCH review refreshes the link preview for the new message', () => {
    const message = 'To be edited ' + Date.now()
    return frisby.put(REST_URL + '/products/2/reviews', {
      headers: jsonHeader,
      body: { message, author: 'Anonymous' }
    })
      .expect('status', 201)
      .then(() => frisby.get(REST_URL + '/products/2/reviews').expect('status', 200))
      .then(({ json }) => {
        const review = findReview(json.data, message)
        const edited = 'Edited with internal link http://[::1]:3000/ ' + Date.now()
        return frisby.patch(REST_URL + '/products/reviews', {
          headers: authHeader,
          body: { id: review._id, message: edited }
        })
          .expect('status', 200)
          .then(() => frisby.get(REST_URL + '/products/2/reviews').expect('status', 200))
          .then(({ json: after }) => {
            const updated = findReview(after.data, edited)
            expect(updated).toBeDefined()
            expect(updated.linkPreview).toBeNull()
          })
      })
  })
})
