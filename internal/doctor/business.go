// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"fmt"
	"io"
)

// BusinessRulesStatus is what a report says about business rules, apart from the kernel probes.
type BusinessRulesStatus struct {
	Profile string `json:"profile"`
	Ready   bool   `json:"ready"`
	Reason  string `json:"reason"`
}

// businessRulesStatusHook is the hook: a build that carries business rules sets it from init. Without it the report
// says nothing about business rules, in text or in JSON.
var businessRulesStatusHook func() *BusinessRulesStatus

func businessRulesStatus() *BusinessRulesStatus {
	if businessRulesStatusHook == nil {
		return nil
	}
	return businessRulesStatusHook()
}

// writeBusinessRules writes the report's business rules line, or nothing when there is no status.
func writeBusinessRules(w io.Writer, s *BusinessRulesStatus) error {
	if s == nil {
		return nil
	}
	if _, err := fmt.Fprintf(w, "\nbusiness rules: %s\n", s.Reason); err != nil {
		return fmt.Errorf("doctor: write business rules: %w", err)
	}
	return nil
}
