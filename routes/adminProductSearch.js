/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const utils = require('../lib/utils')
const models = require('../models/index')

function parseFilterPattern (rawPattern) {
  if (rawPattern === undefined || rawPattern === null || rawPattern === 'undefined') {
    return ''
  }
  if (typeof rawPattern !== 'string') {
    return null
  }
  const pattern = (rawPattern.length <= 200) ? rawPattern : rawPattern.substring(0, 200)
  if (/(\([^)]*[+*?][^)]*\)[+*?{])|(\([^)]+\)\{[\d,]+\})/.test(pattern)) {
    return null
  }
  return pattern
}

module.exports = function adminProductSearch () {
  return async (req, res, next) => {
    try {
      const pattern = parseFilterPattern(req.query.pattern)
      if (pattern === null) {
        return res.status(400).json({ status: 'error', message: 'Invalid filter pattern' })
      }

      let regex
      try {
        regex = new RegExp(pattern, 'i')
      } catch (err) {
        return res.status(400).json({ status: 'error', message: 'Invalid filter pattern' })
      }

      const products = await models.Product.findAll({ order: [['name', 'ASC']] })
      const matched = products.filter((product) => regex.test(product.name) || regex.test(product.description))

      for (let i = 0; i < matched.length; i++) {
        matched[i].name = req.__(matched[i].name)
        matched[i].description = req.__(matched[i].description)
      }

      res.json(utils.queryResultToJson(matched))
    } catch (error) {
      next(error)
    }
  }
}
