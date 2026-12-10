/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const models = require('../models/index')

const MAX_EMAIL_LENGTH = 200

module.exports = function newsletterSubscription () {
  return async (req, res, next) => {
    try {
      const email = req.body.email
      if (typeof email !== 'string' || email.trim() === '' || email.length > MAX_EMAIL_LENGTH) {
        return res.status(400).json({ status: 'error', message: 'Invalid email address' })
      }

      const [subscription, created] = await models.Subscription.findOrCreate({
        where: { email },
        defaults: { email }
      })

      if (!created) {
        return res.status(409).json({ status: 'error', message: 'Email is already subscribed' })
      }

      res.status(201).json({ status: 'success', data: { email: subscription.email } })
    } catch (error) {
      if (error.name === 'SequelizeValidationError' || error.name === 'SequelizeUniqueConstraintError') {
        return res.status(400).json({ status: 'error', message: 'Invalid email address' })
      }
      next(error)
    }
  }
}
