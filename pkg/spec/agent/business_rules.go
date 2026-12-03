// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"maps"
	"strconv"

	"gopkg.in/yaml.v3"
)

// BusinessRules is what a contract writes under an MCP entry's business_rules key. The key is reserved: this file
// reads it as present and checks none of it. A build that carries business rules supplies the layer below from init
// and reads the content through it.
type BusinessRules map[string]yaml.Node

const openBusinessRulesUnavailable = "business rules are not part of this build of Tego; a run that names them is refused"

// BusinessRulesUnavailable is the sentence every command that would start a run naming business_rules prints. Only
// useBusinessRules changes it, from init.
var BusinessRulesUnavailable = openBusinessRulesUnavailable

// compiledBusinessRules is what the rule table keeps of one server's key, independent of later changes to the contract.
type compiledBusinessRules struct{ rules BusinessRules }

// businessRulesLayer is the hook: what a build that carries business rules supplies. Without it the key is present,
// nothing inside it is validated, and the run is refused.
type businessRulesLayer struct {
	schema      *field                  // the schema node of the key
	unavailable string                  // the refusal sentence
	validate    func(*diags, *Contract) // checks the key of every server
	compile     func(*compiler)         // the compile step
}

var (
	// businessRulesNode is the key's node in contractSchema. useBusinessRules overwrites it in place, because the
	// schema tree is built before any init runs.
	businessRulesNode   = openBusinessRulesNode()
	businessRulesFilled *businessRulesLayer
)

func openBusinessRulesNode() *field {
	return nullRefused(&field{kind: kindAny},
		"a business rule cannot be disabled by null", "remove it only in a newly reviewed contract")
}

// useBusinessRules fills the hook. It is called from init in the file of a build that carries business rules.
func useBusinessRules(l businessRulesLayer) {
	businessRulesFilled = &l
	*businessRulesNode = *l.schema
	BusinessRulesUnavailable = l.unavailable
}

// BusinessRulesConfigured includes both source markers and compiled entries.
// Losing either half must not let a caller fall back to the legacy relay.
func (rt *RuleTable) BusinessRulesConfigured() bool {
	if rt == nil {
		return false
	}
	if len(rt.businessRules) != 0 {
		return true
	}
	if rt.Contract != nil {
		for _, s := range rt.Contract.MCP {
			if s.BusinessRules != nil {
				return true
			}
		}
	}
	return false
}

func validateBusinessRules(ds *diags, c *Contract) {
	if businessRulesFilled != nil {
		businessRulesFilled.validate(ds, c)
	}
}

// businessRules records each MCP entry that names the key and warns that the run is refused.
func (k *compiler) businessRules() {
	if businessRulesFilled != nil {
		businessRulesFilled.compile(k)
		return
	}
	for i, s := range k.c.MCP {
		if s.BusinessRules == nil {
			continue
		}
		if k.rt.businessRules == nil {
			k.rt.businessRules = make(map[string]compiledBusinessRules)
		}
		k.rt.businessRules[s.Name] = compiledBusinessRules{rules: maps.Clone(*s.BusinessRules)}
		k.ds.warnf(k.pos("mcp."+strconv.Itoa(i)+".business_rules"), CodeUnenforced, "%s", BusinessRulesUnavailable)
	}
}
