/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

export interface LinkPreview {
  url: string
  title?: string | null
  description?: string | null
}

export interface Review {
  _id: string
  message: string
  author: string
  linkPreview?: LinkPreview | null
}
