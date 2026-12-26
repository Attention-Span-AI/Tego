// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

// What this file exports, only this package's tests call.

// newProcAdmitter is an admitter with an exact lookup of its own (a test's).
func newProcAdmitter() *procAdmitter { return newProcAdmitterOn(newTCPDiag(nil)) }
