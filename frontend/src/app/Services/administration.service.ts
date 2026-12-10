/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

import { environment } from '../../environments/environment'
import { HttpClient } from '@angular/common/http'
import { Injectable } from '@angular/core'
import { catchError, map } from 'rxjs/operators'

@Injectable({
  providedIn: 'root'
})
export class AdministrationService {

  private hostServer = environment.hostServer
  private host = this.hostServer + '/rest/admin'

  constructor (private http: HttpClient) { }

  getApplicationVersion () {
    return this.http.get(this.host + '/application-version').pipe(
      map((response: any) => response.version),
      catchError(error => { throw error })
    )
  }

  searchProducts (pattern: string) {
    return this.http.get(this.host + '/products/search', { params: { pattern } }).pipe(
      map((response: any) => response.data),
      catchError(error => { throw error })
    )
  }

  importProducts (file: File) {
    const formData = new FormData()
    formData.append('file', file, file.name)
    return this.http.post(this.host + '/products/import', formData).pipe(
      map((response: any) => response.data),
      catchError(error => { throw error })
    )
  }

  getUserOrderHistory (userId: number) {
    return this.http.get(this.host + '/users/' + userId + '/order-history').pipe(
      map((response: any) => response.data),
      catchError(error => { throw error })
    )
  }

}
