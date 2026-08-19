/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) return false
  return (
    parts[0] === 127 || // Loopback
    parts[0] === 10 ||  // Private
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) || // Private
    (parts[0] === 192 && parts[1] === 168) || // Private
    (parts[0] === 169 && parts[1] === 254) || // Link-local
    parts[0] === 0 ||   // Current network
    (parts[0] === 128 && parts[1] === 0) || // Reserved / Benchmark
    (parts[0] === 192 && parts[1] === 0 && parts[2] === 2) || // Documentation (TEST-NET-1)
    (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) || // Documentation (TEST-NET-2)
    (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) || // Documentation (TEST-NET-3)
    parts[0] >= 224     // Multicast / Reserved
  )
}

function isPrivateIPv6 (ip: string): boolean {
  const normalized = ip.toLowerCase().trim()
  return (
    normalized === '::1' ||
    normalized === '0:0:0:0:0:0:0:1' ||
    normalized === '::' ||
    normalized === '0:0:0:0:0:0:0:0' ||
    normalized.startsWith('fe80:') || // Link-local
    normalized.startsWith('fec0:') || // Site-local
    normalized.startsWith('fc') ||     // Unique local fc00::/7
    normalized.startsWith('fd') ||     // Unique local fc00::/7
    normalized.startsWith('ff')        // Multicast
  )
}

function isPrivateIP (ip: string): boolean {
  if (ip.startsWith('::ffff:')) {
    return isPrivateIPv4(ip.substring(7))
  }
  if (ip.includes('.')) {
    return isPrivateIPv4(ip)
  }
  if (ip.includes(':')) {
    return isPrivateIPv6(ip)
  }
  return false
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          let parsedUrl: URL
          try {
            parsedUrl = new URL(url)
          } catch (err) {
            throw new Error('Invalid URL')
          }

          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            throw new Error('Only HTTP and HTTPS protocols are allowed')
          }

          let hostname = parsedUrl.hostname
          if (!hostname) {
            throw new Error('Invalid URL hostname')
          }

          if (hostname.startsWith('[') && hostname.endsWith(']')) {
            hostname = hostname.substring(1, hostname.length - 1)
          }

          if (isPrivateIP(hostname) || hostname.toLowerCase() === 'localhost') {
            throw new Error('Blocked possible SSRF attack')
          }

          try {
            const lookupResults = await dns.lookup(hostname, { all: true })
            for (const res of lookupResults) {
              if (isPrivateIP(res.address)) {
                throw new Error('Blocked possible SSRF attack')
              }
            }
          } catch (err: any) {
            if (err.message === 'Blocked possible SSRF attack') {
              throw err
            }
            throw new Error(`Could not resolve hostname: ${err.message}`)
          }

          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error: any) {
          if (
            error.message === 'Blocked possible SSRF attack' ||
            error.message === 'Only HTTP and HTTPS protocols are allowed' ||
            error.message === 'Invalid URL' ||
            error.message === 'Invalid URL hostname'
          ) {
            next(error)
            return
          }
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
