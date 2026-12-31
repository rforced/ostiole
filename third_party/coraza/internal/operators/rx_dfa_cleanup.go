// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.rx && !tinygo

// Changed by Ostiole: release DFA global memory accounting when a table is GC'd.

package operators

import "runtime"

func registerDFACleanup(tbl *dfaTable, acct *dfaAcct) {
	runtime.AddCleanup(tbl, releaseDFAAcct, acct)
}
