// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.rx && tinygo

// Changed by Ostiole: TinyGo stub for DFA table GC cleanup.

package operators

func registerDFACleanup(*dfaTable, *dfaAcct) {}
