/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

/* jslint node: true */

module.exports = (sequelize, { STRING }) => {
  const Subscription = sequelize.define('Subscription', {
    email: {
      type: STRING,
      allowNull: false,
      unique: true,
      validate: {
        isEmail: true
      }
    }
  })

  return Subscription
}
