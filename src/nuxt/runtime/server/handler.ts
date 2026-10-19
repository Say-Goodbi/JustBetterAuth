/// <reference path="./auth-alias.d.ts" />
import { defineEventHandler, getRequestIP, toWebRequest } from 'h3'
import auth from '#justbetterauth/auth'
import type { Auth } from '../../../auth/types'

/** The whole auth API: a Web Request in, a Web Response out. The socket address is the client address. */
export default defineEventHandler((event) =>
  (auth as Auth).handler(toWebRequest(event), { ip: getRequestIP(event) ?? 'unknown' }),
)
