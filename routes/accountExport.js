/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const insecurity = require('../lib/insecurity')
const db = require('../data/mongodb')
const models = require('../models/index')

module.exports = function accountExport () {
  return async (req, res, next) => {
    const loggedInUser = insecurity.authenticatedUsers.get(req.headers.authorization.replace('Bearer ', ''))
    if (loggedInUser && loggedInUser.data && loggedInUser.data.email && loggedInUser.data.id) {
      try {
        const user = await models.User.findByPk(loggedInUser.data.id)
        if (!user) {
          return res.status(404).json({ status: 'error', message: 'User not found' })
        }
        const maskedEmail = user.email.replace(/[aeiou]/gi, '*')
        const orders = await db.orders.find({ email: maskedEmail })
        const exportData = {
          profile: {
            id: user.id,
            username: user.username,
            email: user.email,
            role: user.role,
            profileImage: user.profileImage,
            lastLoginIp: user.lastLoginIp
          },
          orderHistory: orders.map(order => ({
            orderId: order.orderId,
            totalPrice: order.totalPrice,
            bonus: order.bonus,
            delivered: order.delivered,
            eta: order.eta,
            products: order.products
          }))
        }
        res.status(200).json({ status: 'success', data: exportData })
      } catch (error) {
        next(error)
      }
    } else {
      next(new Error('Blocked illegal activity by ' + req.connection.remoteAddress))
    }
  }
}
