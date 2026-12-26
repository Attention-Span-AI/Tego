// SPDX-License-Identifier: AGPL-3.0-only

package scan

import (
	"context"
	"encoding/json"
	"strconv"
)

// collectAdvancedUnits shares byte, file and enumeration allowances across all
// local accounts. A remainder source survives when result capacity stops reads.
func collectAdvancedUnits(ctx context.Context, accounts []localAccount, userRoots, systemRoots []string, budget *contentBudget) (unitSnapshot, unitSnapshot) {
	return collectAdvancedUnitsOwned(ctx, accounts, userRoots, systemRoots, budget, 0)
}

// machineUID is explicit so synthetic trees exercise machine ownership checks
// without granting a unit test root. Production always supplies uid zero.
func collectAdvancedUnitsOwned(ctx context.Context, accounts []localAccount, userRoots, systemRoots []string, budget *contentBudget, machineUID uint32) (users, system unitSnapshot) {
	budget.unitCache = newUnitReadCache(append(append([]string{}, userRoots...), systemRoots...), machineUID)
	defer func() {
		budget.unitCache.finish(&users, &system)
		budget.unitCache = nil
	}()
	merge := &advancedMerge{users: &users, system: &system, seenSources: map[string]bool{}}
	// System configuration is read once with root ownership checks.
	if !merge.add(merge.system, collectUnits(ctx, systemRoots, machineUID, budget), nil, true) {
		return users, system
	}
	seen := map[string]bool{}
	for _, a := range accounts {
		key := a.Home + ":" + strconv.FormatUint(uint64(a.UID), 10)
		if seen[key] {
			continue
		}
		seen[key] = true
		uid := a.UID
		if !merge.add(merge.users, collectUnits(ctx, userUnitRoots(a.Home, userRoots), a.UID, budget), &uid, false) {
			break
		}
		if ctx.Err() != nil || budget.remaining <= 0 || budget.files >= budget.maxFiles() {
			users.Sources = append(users.Sources, projectSource("", errLimit))
			break
		}
	}
	return users, system
}

// advancedMerge adds each account's units to the result, within the sources and items the whole result may hold.
type advancedMerge struct {
	users, system          *unitSnapshot
	sourceBytes, itemBytes int
	seenSources            map[string]bool
}

// add appends the sources and items of got to dst and reports whether the result still has room. The items are
// marked with the account that owns them, or as the machine's.
func (m *advancedMerge) add(dst *unitSnapshot, got unitSnapshot, uid *uint32, isSystem bool) bool {
	for _, p := range got.Sources {
		key := p.Path + "\x00" + p.State + "\x00" + p.Reason
		if m.seenSources[key] {
			continue
		}
		m.seenSources[key] = true
		b, _ := json.Marshal(p)
		if len(m.users.Sources)+len(m.system.Sources) >= 1700 || m.sourceBytes+len(b) > 350<<10 {
			dst.Sources = append(dst.Sources, projectSource("", errLimit))
			return false
		}
		m.sourceBytes += len(b)
		dst.Sources = append(dst.Sources, p)
	}
	for _, p := range got.Items {
		p.UID, p.System = uid, isSystem
		b, _ := json.Marshal(p)
		if len(m.users.Items)+len(m.system.Items) >= 512 || m.itemBytes+len(b) > 450<<10 {
			dst.Sources = append(dst.Sources, projectSource("", errLimit))
			return false
		}
		m.itemBytes += len(b)
		dst.Items = append(dst.Items, p)
	}
	return true
}
