/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const db = require('../data/mongodb')
const models = require('../models/index')

module.exports = function adminUserOrderHistory () {
  return async (req, res, next) => {
    try {
      const userId = parseInt(req.params.userId, 10)
      if (isNaN(userId) || userId <= 0) {
        return res.status(400).json({ status: 'error', message: 'Invalid user ID' })
      }

      const user = await models.User.findByPk(userId)
      if (!user) {
        return res.status(404).json({ status: 'error', message: 'User not found' })
      }

      const maskedEmail = user.email.replace(/[aeiou]/gi, '*')
      const orders = await db.orders.find({ email: maskedEmail })

      res.status(200).json({
        status: 'success',
        data: {
          userId: user.id,
          email: user.email,
          orders: orders.map(order => ({
            orderId: order.orderId,
            totalPrice: order.totalPrice,
            bonus: order.bonus,
            delivered: order.delivered,
            eta: order.eta,
            products: order.products
          }))
        }
      })
    } catch (error) {
      next(error)
    }
  }
}
