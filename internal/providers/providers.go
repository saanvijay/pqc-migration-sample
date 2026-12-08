// Package providers imports every built-in crypto provider for its init()
// side effect, so a single blank-import of this package makes all providers
// show up in pqc.List().
package providers

import (
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers/circl"
	_ "github.com/saanvijay/pqc-migration-sample/internal/providers/stdlib"
)
