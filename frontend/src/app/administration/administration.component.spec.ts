/*
 * Copyright (c) 2014-2021 Bjoern Kimminich.
 * SPDX-License-Identifier: MIT
 */

import { UserDetailsComponent } from '../user-details/user-details.component'
import { FeedbackDetailsComponent } from '../feedback-details/feedback-details.component'

import { FeedbackService } from '../Services/feedback.service'
import { AdministrationService } from '../Services/administration.service'
import { UserService } from '../Services/user.service'
import { async, ComponentFixture, fakeAsync, TestBed, tick } from '@angular/core/testing'

import { AdministrationComponent } from './administration.component'
import { MatTableModule } from '@angular/material/table'
import { HttpClientTestingModule } from '@angular/common/http/testing'
import { MatDialog, MatDialogModule } from '@angular/material/dialog'
import { TranslateModule, TranslateService } from '@ngx-translate/core'
import { of } from 'rxjs'
import { throwError } from 'rxjs/internal/observable/throwError'
import { MatPaginatorModule } from '@angular/material/paginator'
import { MatCardModule } from '@angular/material/card'
import { MatDividerModule } from '@angular/material/divider'
import { MatIconModule } from '@angular/material/icon'
import { MatFormFieldModule } from '@angular/material/form-field'
import { MatInputModule } from '@angular/material/input'
import { MatButtonModule } from '@angular/material/button'
import { FormsModule } from '@angular/forms'

describe('AdministrationComponent', () => {
  let component: AdministrationComponent
  let fixture: ComponentFixture<AdministrationComponent>
  let dialog: any
  let userService: any
  let feedbackService: any
  let administrationService: any

  beforeEach(async(() => {

    dialog = jasmine.createSpyObj('MatDialog',['open'])
    dialog.open.and.returnValue(null)
    userService = jasmine.createSpyObj('UserService',['find'])
    userService.find.and.returnValue(of([{ email: 'User1' }, { email: 'User2' }]))
    feedbackService = jasmine.createSpyObj('FeedbackService', ['find','del'])
    feedbackService.find.and.returnValue(of([{ comment: 'Feedback1' }, { comment: 'Feedback2' }]))
    feedbackService.del.and.returnValue(of(null))
    administrationService = jasmine.createSpyObj('AdministrationService', ['searchProducts', 'importProducts', 'getUserOrderHistory'])
    administrationService.searchProducts.and.returnValue(of([{ name: 'Apple Juice', description: 'Sweet', price: 1.99 }]))
    administrationService.importProducts.and.returnValue(of({ imported: 2, extractedFiles: 3 }))
    administrationService.getUserOrderHistory.and.returnValue(of({
      userId: 1,
      email: 'admin@juice-sh.op',
      orders: [{ orderId: 'abcd-1234', totalPrice: 8.96, delivered: false, products: [{ name: 'Apple Juice', quantity: 3 }] }]
    }))

    TestBed.configureTestingModule({
      imports: [
        HttpClientTestingModule,

        MatTableModule,
        TranslateModule.forRoot(),
        MatDialogModule,
        MatPaginatorModule,
        MatDividerModule,
        MatCardModule,
        MatIconModule,
        MatFormFieldModule,
        MatInputModule,
        MatButtonModule,
        FormsModule
      ],
      declarations: [ AdministrationComponent ],
      providers: [
        { provide: MatDialog, useValue: dialog },
        { provide: UserService , useValue: userService },
        { provide: FeedbackService, useValue: feedbackService },
        { provide: AdministrationService, useValue: administrationService }
      ]
    })
    .compileComponents()
  }))

  beforeEach(() => {
    fixture = TestBed.createComponent(AdministrationComponent)
    component = fixture.componentInstance
    fixture.detectChanges()
  })

  it('should create', () => {
    expect(component).toBeTruthy()
  })

  it('should find all users via the UserService' , () => {
    component.findAllUsers()
    expect(component.userDataSource.data.length).toBe(2)
    expect(component.userDataSource.data[0].email).toMatch(/User1/)
    expect(component.userDataSource.data[1].email).toMatch(/User2/)
  })

  it('should give an error if UserService fails to find all users' , fakeAsync(() => {
    userService.find.and.returnValue(throwError('Error'))
    component.findAllUsers()

    tick()

    expect(component.error).toBe('Error')
  }))

  it('should find all feedbacks via FeedbackService', () => {
    component.findAllFeedbacks()
    expect(component.feedbackDataSource.data.length).toBe(2)
    expect(component.feedbackDataSource.data[0].comment).toMatch(/Feedback1/)
    expect(component.feedbackDataSource.data[1].comment).toMatch(/Feedback2/)
  })

  it('should give an error if FeedbackService fails to find all feedbacks' , fakeAsync(() => {
    feedbackService.find.and.returnValue(throwError('Error'))
    component.findAllFeedbacks()

    tick()

    expect(component.error).toBe('Error')
  }))

  it('should refresh all feedbacks after deletion', () => {
    spyOn(component,'findAllFeedbacks')
    component.deleteFeedback(1)
    expect(component.findAllFeedbacks).toHaveBeenCalled()
    expect(feedbackService.del).toHaveBeenCalledWith(1)
  })

  it('should give an error if FeedbackService fails to delete feedback', fakeAsync(() => {
    feedbackService.del.and.returnValue(throwError('Error'))
    component.deleteFeedback(1)

    tick()

    expect(component.error).toBe('Error')
  }))

  it('should open the UserDetailsComponent to show details' , () => {
    component.showUserDetail(1)
    expect(dialog.open).toHaveBeenCalledWith(UserDetailsComponent, { data: { id: 1 } })
  })

  it('should open the FeedbackDetailsComponent to show details' , () => {
    component.showFeedbackDetails('Feedback', 1)
    expect(dialog.open).toHaveBeenCalledWith(FeedbackDetailsComponent, { data: { feedback: 'Feedback', id: 1 } })
  })

  it('should have three columns in the user table', () => {
    expect(component.userColumns.length).toBe(3)
    expect(component.userColumns[0]).toBe('user')
    expect(component.userColumns[1]).toBe('email')
    expect(component.userColumns[2]).toBe('user_detail')
  })

  it('should have four columns in the feedback table' , () => {
    expect(component.feedbackColumns.length).toBe(4)
    expect(component.feedbackColumns[0]).toBe('user')
    expect(component.feedbackColumns[1]).toBe('comment')
    expect(component.feedbackColumns[2]).toBe('rating')
    expect(component.feedbackColumns[3]).toBe('remove')
  })

  it('should search products via AdministrationService', () => {
    component.filterPattern = 'Apple'
    component.searchProducts()
    expect(administrationService.searchProducts).toHaveBeenCalledWith('Apple')
    expect(component.productDataSource.data.length).toBe(1)
    expect(component.productDataSource.data[0].name).toBe('Apple Juice')
  })

  it('should give an error if AdministrationService fails to search products', fakeAsync(() => {
    administrationService.searchProducts.and.returnValue(throwError({ error: { message: 'Invalid filter pattern' } }))
    component.searchProducts()

    tick()

    expect(component.productSearchError).toBe('Invalid filter pattern')
  }))

  it('should import products via AdministrationService', () => {
    const file = new File([''], 'catalog.zip', { type: 'application/zip' })
    component.importFile = file
    component.importProducts()
    expect(administrationService.importProducts).toHaveBeenCalledWith(file)
    expect(component.productImportSuccess).toBe('2 products imported (3 files extracted)')
    expect(component.importFile).toBeNull()
  })

  it('should give an error if AdministrationService fails to import products', fakeAsync(() => {
    administrationService.importProducts.and.returnValue(throwError({ error: { message: 'Invalid catalog format' } }))
    component.importFile = new File([''], 'catalog.zip', { type: 'application/zip' })
    component.importProducts()

    tick()

    expect(component.productImportError).toBe('Invalid catalog format')
  }))

  it('should lookup user orders via AdministrationService', () => {
    component.lookupUserId = '1'
    component.lookupUserOrders()
    expect(administrationService.getUserOrderHistory).toHaveBeenCalledWith(1)
    expect(component.userOrderHistory.email).toBe('admin@juice-sh.op')
    expect(component.userOrderHistory.orders.length).toBe(1)
  })

  it('should give an error for invalid user ID on order lookup', () => {
    component.lookupUserId = 'abc'
    component.lookupUserOrders()
    expect(component.userOrderLookupError).toBe('Invalid user ID')
    expect(administrationService.getUserOrderHistory).not.toHaveBeenCalled()
  })

  it('should give an error if AdministrationService fails to lookup user orders', fakeAsync(() => {
    administrationService.getUserOrderHistory.and.returnValue(throwError({ error: { message: 'User not found' } }))
    component.lookupUserId = '999'
    component.lookupUserOrders()

    tick()

    expect(component.userOrderLookupError).toBe('User not found')
  }))
})
