/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const frisby = require('frisby')

const jsonHeader = { 'content-type': 'application/json' }
const REST_URL = 'http://localhost:3000/rest'

describe('/rest/products/search-by-name', () => {
  it('GET product search by name returns matching products', () => {
    return frisby.get(REST_URL + '/products/search-by-name?name=Apple', {
      headers: jsonHeader
    })
      .expect('status', 200)
      .expect('header', 'content-type', /application\/json/)
      .then(({ json }) => {
        expect(json.data.length).toBeGreaterThan(0)
        expect(json.data[0].name).toBe('Apple Juice (1000ml)')
      })
  })

  it('GET product search by name does not match descriptions', () => {
    return frisby.get(REST_URL + '/products/search-by-name?name=all-time%20classic', {
      headers: jsonHeader
    })
      .expect('status', 200)
      .then(({ json }) => {
        expect(json.data.length).toBe(0)
      })
  })

  it('GET product search by name with empty name returns all products', () => {
    return frisby.get(REST_URL + '/products/search-by-name?name=', {
      headers: jsonHeader
    })
      .expect('status', 200)
      .then(({ json: emptyName }) => {
        return frisby.get(REST_URL + '/products/search?q=', {
          headers: jsonHeader
        })
          .expect('status', 200)
          .then(({ json: allProducts }) => {
            expect(emptyName.data.length).toBe(allProducts.data.length)
          })
      })
  })

  it('GET product search by name is case insensitive', () => {
    return frisby.get(REST_URL + '/products/search-by-name?name=apple', {
      headers: jsonHeader
    })
      .expect('status', 200)
      .then(({ json }) => {
        expect(json.data.length).toBeGreaterThan(0)
        expect(json.data[0].name).toBe('Apple Juice (1000ml)')
      })
  })
})
