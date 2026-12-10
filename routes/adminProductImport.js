/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

const fs = require('fs')
const path = require('path')
const os = require('os')
const unzipper = require('unzipper')
const utils = require('../lib/utils')
const models = require('../models/index')
const insecurity = require('../lib/insecurity')

const UPLOADS_DIR = path.resolve('frontend/dist/frontend/assets/public/images/uploads/')
const PRODUCTS_DIR = path.resolve('frontend/dist/frontend/assets/public/images/products/')
const CATALOG_NAMES = new Set(['catalog.json', 'products.json'])
const MAX_IMPORT_PRODUCTS = 100

function isImageFile (fileName) {
  const ext = path.extname(fileName).toLowerCase()
  return ext === '.jpg' || ext === '.jpeg' || ext === '.png' || ext === '.gif'
}

function safeUploadPath (fileName) {
  const sanitized = path.basename(insecurity.sanitizeFilename(fileName))
  const destPath = path.resolve(UPLOADS_DIR, sanitized)
  if (!destPath.startsWith(UPLOADS_DIR + path.sep)) {
    return null
  }
  return destPath
}

function extractZipToUploads (buffer) {
  return new Promise((resolve, reject) => {
    const tempFile = path.join(os.tmpdir(), `product-import-${Date.now()}.zip`)
    fs.writeFile(tempFile, buffer, (writeErr) => {
      if (writeErr) {
        return reject(writeErr)
      }
      const entryPromises = []
      let catalog = null
      let extractedCount = 0

      fs.mkdir(UPLOADS_DIR, { recursive: true }, () => {
        fs.createReadStream(tempFile)
          .pipe(unzipper.Parse())
          .on('entry', (entry) => {
            const fileName = path.basename(insecurity.sanitizeFilename(entry.path))
            if (!fileName || entry.path.endsWith('/')) {
              entry.autodrain()
              return
            }
            const lowerName = fileName.toLowerCase()
            if (CATALOG_NAMES.has(lowerName)) {
              entryPromises.push(new Promise((res, rej) => {
                const chunks = []
                entry.on('data', (chunk) => chunks.push(chunk))
                entry.on('end', () => {
                  try {
                    catalog = JSON.parse(Buffer.concat(chunks).toString('utf8'))
                    res()
                  } catch (err) {
                    rej(err)
                  }
                })
                entry.on('error', rej)
              }))
              return
            }
            if (isImageFile(fileName)) {
              const destPath = safeUploadPath(fileName)
              if (!destPath) {
                entry.autodrain()
                return
              }
              extractedCount++
              entryPromises.push(new Promise((res, rej) => {
                entry.pipe(fs.createWriteStream(destPath))
                  .on('finish', res)
                  .on('error', rej)
              }))
              return
            }
            entry.autodrain()
          })
          .on('error', reject)
          .on('close', () => {
            Promise.all(entryPromises)
              .then(() => {
                fs.unlink(tempFile, () => {})
                resolve({ catalog, extractedCount })
              })
              .catch(reject)
          })
      })
    })
  })
}

async function importProductsFromCatalog (catalog) {
  const products = Array.isArray(catalog) ? catalog : catalog.products
  if (!Array.isArray(products)) {
    throw new Error('Invalid catalog format')
  }
  if (products.length > MAX_IMPORT_PRODUCTS) {
    throw new Error(`Catalog exceeds maximum of ${MAX_IMPORT_PRODUCTS} products`)
  }
  await fs.promises.mkdir(PRODUCTS_DIR, { recursive: true })
  const created = []
  for (const item of products) {
    const imageName = path.basename(insecurity.sanitizeFilename(item.image || 'undefined.png'))
    const uploadPath = path.join(UPLOADS_DIR, imageName)
    const productPath = path.join(PRODUCTS_DIR, imageName)
    if (fs.existsSync(uploadPath)) {
      await fs.promises.copyFile(uploadPath, productPath)
    }
    const product = await models.Product.create({
      name: item.name,
      description: item.description || '',
      price: item.price != null ? item.price : 0,
      deluxePrice: item.deluxePrice != null ? item.deluxePrice : (item.price != null ? item.price : 0),
      image: imageName
    })
    await models.Quantity.create({
      ProductId: product.id,
      quantity: item.quantity !== undefined ? item.quantity : 50,
      limitPerUser: item.limitPerUser || null
    })
    created.push(product)
  }
  return created
}

module.exports = function adminProductImport () {
  return async (req, res, next) => {
    try {
      const { file } = req
      if (!file) {
        return res.status(400).json({ status: 'error', message: 'No file uploaded' })
      }
      if (!utils.endsWith(file.originalname.toLowerCase(), '.zip')) {
        return res.status(400).json({ status: 'error', message: 'File must be a ZIP archive' })
      }
      if (!file.buffer || utils.disableOnContainerEnv()) {
        return res.status(400).json({ status: 'error', message: 'File upload is not available in this environment' })
      }

      const { catalog, extractedCount } = await extractZipToUploads(file.buffer)
      if (!catalog) {
        return res.status(400).json({ status: 'error', message: 'ZIP must contain catalog.json or products.json' })
      }

      const created = await importProductsFromCatalog(catalog)
      res.json({
        status: 'success',
        data: {
          extractedFiles: extractedCount,
          imported: created.length,
          products: created.map((p) => p.dataValues)
        }
      })
    } catch (error) {
      if (error.message === 'Invalid catalog format' || error.message.startsWith('Catalog exceeds maximum')) {
        return res.status(400).json({ status: 'error', message: error.message })
      }
      next(error)
    }
  }
}
