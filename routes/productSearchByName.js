/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const utils = require('../lib/utils')
const models = require('../models/index')
const Op = models.Sequelize.Op

module.exports = function productSearchByName () {
  return async (req, res, next) => {
    try {
      const rawName = req.query.name
      if (rawName !== undefined && rawName !== null && typeof rawName !== 'string') {
        return res.status(400).json({ status: 'error', message: 'Invalid search name' })
      }
      let name = rawName === 'undefined' || rawName === undefined || rawName === null ? '' : rawName
      name = (name.length <= 200) ? name : name.substring(0, 200)

      const where = name
        ? { name: { [Op.like]: `%${name}%` } }
        : {}

      const products = await models.Product.findAll({
        where,
        order: [['name', 'ASC']]
      })

      for (let i = 0; i < products.length; i++) {
        products[i].name = req.__(products[i].name)
        products[i].description = req.__(products[i].description)
      }

      res.json(utils.queryResultToJson(products))
    } catch (error) {
      next(error)
    }
  }
}
