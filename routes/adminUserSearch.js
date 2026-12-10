/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const models = require('../models/index')

module.exports = function adminUserSearch () {
  return async (req, res, next) => {
    try {
      const rawUsername = req.query.username
      if (typeof rawUsername !== 'string' || rawUsername.trim() === '') {
        return res.status(400).json({ status: 'error', message: 'Invalid username' })
      }
      const username = rawUsername.length <= 200 ? rawUsername : rawUsername.substring(0, 200)

      const user = await models.User.findOne({
        where: { username },
        attributes: { exclude: ['password', 'totpSecret'] }
      })

      if (!user) {
        return res.status(404).json({ status: 'error', message: 'User not found' })
      }

      res.status(200).json({ status: 'success', data: user })
    } catch (error) {
      next(error)
    }
  }
}
