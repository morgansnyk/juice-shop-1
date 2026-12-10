/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

import { UserDetailsComponent } from '../user-details/user-details.component'
import { FeedbackDetailsComponent } from '../feedback-details/feedback-details.component'
import { MatDialog } from '@angular/material/dialog'
import { FeedbackService } from '../Services/feedback.service'
import { MatTableDataSource } from '@angular/material/table'
import { UserService } from '../Services/user.service'
import { AdministrationService } from '../Services/administration.service'
import { Component, OnInit, ViewChild, QueryList } from '@angular/core'
import { DomSanitizer } from '@angular/platform-browser'
import { dom, library } from '@fortawesome/fontawesome-svg-core'
import { faArchive, faEye, faHome, faTrashAlt, faUser } from '@fortawesome/free-solid-svg-icons'
import { MatPaginator } from '@angular/material/paginator'
import { TranslateModule, TranslateService } from '@ngx-translate/core'

library.add(faUser, faEye, faHome, faArchive, faTrashAlt)
dom.watch()

@Component({
  selector: 'app-administration',
  templateUrl: './administration.component.html',
  styleUrls: ['./administration.component.scss']
})
export class AdministrationComponent implements OnInit {

  public userDataSource: any
  public userDataSourceHidden: any
  public userColumns = ['user','email','user_detail']
  public feedbackDataSource: any
  public feedbackColumns = ['user', 'comment', 'rating', 'remove']
  public productDataSource: any
  public productColumns = ['name', 'description', 'price']
  public filterPattern = ''
  public productSearchError: any
  public importFile: File | null = null
  public productImportError: any
  public productImportSuccess: string | null = null
  public lookupUserId = ''
  public userOrderHistory: any = null
  public userOrderLookupError: any
  public userOrderColumns = ['orderId', 'totalPrice', 'delivered', 'products']
  public resultsLengthProducts = 0
  public error: any
  public resultsLengthUser = 0
  public resultsLengthFeedback = 0
  @ViewChild('paginatorUsers') paginatorUsers: MatPaginator
  @ViewChild('paginatorFeedb') paginatorFeedb: MatPaginator
  @ViewChild('paginatorProducts') paginatorProducts: MatPaginator
  constructor (private dialog: MatDialog, private userService: UserService, private feedbackService: FeedbackService,
    private administrationService: AdministrationService, private sanitizer: DomSanitizer) {}

  ngOnInit () {
    this.findAllUsers()
    this.findAllFeedbacks()
  }

  findAllUsers () {
    this.userService.find().subscribe((users) => {
      this.userDataSource = users
      this.userDataSourceHidden = users
      for (let user of this.userDataSource) {
        user.email = this.sanitizer.bypassSecurityTrustHtml(`<span class="${user.token ? 'confirmation' : 'error'}">${user.email}</span>`)
      }
      this.userDataSource = new MatTableDataSource(this.userDataSource)
      this.userDataSource.paginator = this.paginatorUsers
      this.resultsLengthUser = users.length

    },(err) => {
      this.error = err
      console.log(this.error)
    })
  }

  findAllFeedbacks () {
    this.feedbackService.find().subscribe((feedbacks) => {
      this.feedbackDataSource = feedbacks
      for (let feedback of this.feedbackDataSource) {
        feedback.comment = this.sanitizer.bypassSecurityTrustHtml(feedback.comment)
      }
      this.feedbackDataSource = new MatTableDataSource(this.feedbackDataSource)
      this.feedbackDataSource.paginator = this.paginatorFeedb
      this.resultsLengthFeedback = feedbacks.length
    },(err) => {
      this.error = err
      console.log(this.error)
    })
  }

  deleteFeedback (id: number) {
    this.feedbackService.del(id).subscribe(() => {
      this.findAllFeedbacks()
    },(err) => {
      this.error = err
      console.log(this.error)
    })
  }

  searchProducts () {
    this.productSearchError = undefined
    this.administrationService.searchProducts(this.filterPattern.trim()).subscribe((products) => {
      this.productDataSource = new MatTableDataSource(products)
      this.productDataSource.paginator = this.paginatorProducts
      this.resultsLengthProducts = products.length
    }, (err) => {
      this.productSearchError = err.error?.message || err.error?.error || err
      console.log(this.productSearchError)
    })
  }

  onImportFileSelected (event: Event) {
    const input = event.target as HTMLInputElement
    this.importFile = input.files?.length ? input.files[0] : null
    this.productImportError = undefined
    this.productImportSuccess = null
  }

  importProducts () {
    if (!this.importFile) {
      return
    }
    this.productImportError = undefined
    this.productImportSuccess = null
    this.administrationService.importProducts(this.importFile).subscribe((result) => {
      this.productImportSuccess = `${result.imported} products imported (${result.extractedFiles} files extracted)`
      this.importFile = null
    }, (err) => {
      this.productImportError = err.error?.message || err.error?.error || err
      console.log(this.productImportError)
    })
  }

  lookupUserOrders () {
    const userId = parseInt(this.lookupUserId.trim(), 10)
    if (isNaN(userId) || userId <= 0) {
      this.userOrderLookupError = 'Invalid user ID'
      this.userOrderHistory = null
      return
    }
    this.userOrderLookupError = undefined
    this.administrationService.getUserOrderHistory(userId).subscribe((data) => {
      this.userOrderHistory = data
    }, (err) => {
      this.userOrderLookupError = err.error?.message || err.error?.error || err
      this.userOrderHistory = null
      console.log(this.userOrderLookupError)
    })
  }

  formatOrderProducts (products: any[]) {
    return products.map(p => `${p.name} (x${p.quantity})`).join(', ')
  }

  showUserDetail (id: number) {
    this.dialog.open(UserDetailsComponent, {
      data: {
        id: id
      }
    })
  }

  showFeedbackDetails (feedback: any, id: number) {
    this.dialog.open(FeedbackDetailsComponent, {
      data: {
        feedback: feedback,
        id: id
      }
    })
  }

  times (numberOfTimes: number) {
    return Array(numberOfTimes).fill('★')
  }
}
