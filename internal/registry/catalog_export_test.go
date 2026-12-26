// SPDX-License-Identifier: AGPL-3.0-only

package registry

import "context"

func (p Places) Catalog() ([]CatalogEntry, []CatalogRoot) {
	return p.CatalogContext(context.Background())
}
